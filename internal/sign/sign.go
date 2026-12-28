// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package sign signs APKs with a single PIV key and its certificate.
package sign

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/go-piv/piv-go/v2/piv"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apkwriter"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/signer"
	"pxy.se/go/apk-piv-sign/internal/v4signer"
	"pxy.se/go/apk-piv-sign/internal/zip"
)

func signFile(ctx context.Context, o options, stderr io.Writer) error {
	// Check obvious output conflicts before asking for a PIN. Exclusive
	// creation in save also covers files that appear during signing.
	for _, path := range []string{o.out, o.idsig} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("output %q: %w", path, os.ErrExist)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("check output: %w", err)
		}
	}
	apk, err := os.ReadFile(o.in)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	src := datasource.NewBytes(apk)
	if err := validateAPK(src); err != nil {
		return fmt.Errorf("read APK: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	readers, err := piv.Cards()
	if err != nil {
		return fmt.Errorf("list PC/SC readers: %w", err)
	}
	o.reader, err = selectReader(readers, o.reader)
	if err != nil {
		return err
	}
	token, err := piv.Open(o.reader)
	if err != nil {
		return fmt.Errorf("open %q: %w", o.reader, err)
	}
	ui := console{out: stderr, readPIN: func(prompt string) (string, error) {
		return readPIN(ctx, int(os.Stdin.Fd()), prompt)
	}}
	signed, idsig, err := signAPK(src, o, token, ui)
	if closeErr := token.Close(); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("close %q: %w", o.reader, closeErr))
	}
	if err != nil {
		return err
	}
	if err := save(ctx, o, signed, idsig); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "\nWrote %s\n", o.out)
	if o.v4 {
		fmt.Fprintf(stderr, "Wrote %s\n", o.idsig)
	}
	return nil
}

func validateAPK(src datasource.DataSource) error {
	end, err := zip.FindEOCD(src)
	if err != nil {
		return err
	}
	if end.CDStartOffset+end.CDSize != end.Offset {
		return errors.New("invalid ZIP central directory bounds")
	}
	entries, err := zip.ParseCD(src, end)
	if err != nil {
		return err
	}
	manifest := false
	for i := range entries {
		e := &entries[i]
		start, err := zip.EntryDataOffset(src, e)
		if err != nil {
			return fmt.Errorf("locate %q: %w", e.Name, err)
		}
		if start+int64(e.CompressedSize) > end.CDStartOffset {
			return fmt.Errorf("entry %q exceeds the data region", e.Name)
		}
		if e.Name == "AndroidManifest.xml" {
			manifest = true
		}
	}
	if !manifest {
		return errors.New("missing AndroidManifest.xml")
	}
	return nil
}

func signAPK(src datasource.DataSource, o options, token card, ui console) (apk, idsig []byte, err error) {
	key, cert, err := openKey(token, o.slot, signatureNames(o), ui)
	if err != nil {
		return nil, nil, err
	}
	alg, err := algo.PickAlgorithm(key)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		key.pin = ""
		// The packages that build the signatures wrap an error from the card in
		// details that don't help the user.
		if err != nil && key.failed != nil {
			err = key.failed
		}
	}()
	key.describe(o, cert)
	if o.v1 {
		src, err = injectV1(src, key, cert, o)
		if err != nil {
			return nil, nil, fmt.Errorf("sign v1: %w", err)
		}
		if !o.v2 && !o.v3 {
			apk, err := datasource.ReadAll(src)
			return apk, nil, err
		}
	}
	cfg := &signer.SignerConfig{
		PrivateKey: key,
		Certs:      []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{alg},
	}
	w := apkwriter.SignedAPKWriter{
		Src: src, Signers: []*signer.SignerConfig{cfg}, SkipV2: !o.v2, Align: o.align,
	}
	if o.v3 {
		w.V3MinSdk, w.V3MaxSdk = int32(o.min3), int32(o.max3)
	}
	if o.v31 {
		w.V31MinSdk, w.V31MaxSdk = int32(o.min31), int32(o.max31)
	}
	var signed bytes.Buffer
	if err := w.Write(&signed); err != nil {
		return nil, nil, fmt.Errorf("sign APK: %w", err)
	}
	if !o.v4 {
		return signed.Bytes(), nil, nil
	}
	v4 := v4signer.Config{PrivateKey: key, Cert: cert, Algorithm: alg}
	if o.v31 {
		v4.V41PrivateKey, v4.V41Cert, v4.V41Algorithm = key, cert, alg
	}
	idsig, err = v4signer.Sign(datasource.NewBytes(signed.Bytes()), &v4)
	if err != nil {
		return nil, nil, fmt.Errorf("sign v4: %w", err)
	}
	return signed.Bytes(), idsig, nil
}

// save creates new files only after all the signatures have succeeded.
func save(ctx context.Context, o options, apk, idsig []byte) (err error) {
	write := func(name string, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return fmt.Errorf("create output: %w", err)
		}
		_, err = f.Write(data)
		if err = errors.Join(err, f.Close()); err != nil {
			return fmt.Errorf("write output: %w", errors.Join(err, os.Remove(name)))
		}
		return nil
	}
	if o.v4 {
		if err := write(o.idsig, idsig); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, os.Remove(o.idsig))
			}
		}()
	}
	return write(o.out, apk)
}
