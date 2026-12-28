// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package v1signer

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/x509"
	"io"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/testutil"
	v1pkg "pxy.se/go/apk-piv-sign/internal/verifier/v1"
	zippkg "pxy.se/go/apk-piv-sign/internal/zip"
)

func makeTestAPK(t *testing.T) []byte {
	t.Helper()
	return testutil.Zip(t, map[string][]byte{
		"AndroidManifest.xml":    []byte("<manifest/>"),
		"classes.dex":            bytes.Repeat([]byte{0x42}, 4096),
		"res/values/strings.xml": []byte("<resources><string name=\"app_name\">Test</string></resources>"),
	})
}

func testV1RoundTrip(t *testing.T, priv crypto.Signer, cert *x509.Certificate) {
	apkBytes := makeTestAPK(t)
	ds := datasource.NewBytes(apkBytes)

	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := zippkg.ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Sign(ds, entries, &SignerConfig{PrivateKey: priv, Cert: cert})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Build a new APK with v1 signature files injected
	var signed bytes.Buffer
	zr, err := zip.NewReader(bytes.NewReader(apkBytes), int64(len(apkBytes)))
	if err != nil {
		t.Fatal(err)
	}
	ww := zip.NewWriter(&signed)
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		w, err := ww.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, rc); err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	for name, data := range map[string][]byte{
		"META-INF/MANIFEST.MF":          out.Manifest,
		"META-INF/CERT.SF":              out.SF,
		"META-INF/CERT" + out.Extension: out.PKCS7,
	} {
		w, err := ww.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := ww.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify with the existing v1 verifier
	signedBytes := signed.Bytes()
	signedDS := datasource.NewBytes(signedBytes)
	signedEOCD, err := zippkg.FindEOCD(signedDS)
	if err != nil {
		t.Fatal(err)
	}
	signedEntries, err := zippkg.ParseCD(signedDS, signedEOCD)
	if err != nil {
		t.Fatal(err)
	}

	res, err := v1pkg.Verify(signedDS, signedEntries)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Verified {
		t.Errorf("v1 not verified. Errors: %v", res.Errors)
		for _, s := range res.Signers {
			t.Errorf("  signer %s: verified=%v errors=%v", s.SFFile, s.Verified, s.Errors)
		}
	}
}

func TestV1SignRSA(t *testing.T) {
	key := testutil.RSAKey(t)
	testV1RoundTrip(t, key, testutil.Cert(t, key, "v1-test"))
}

func TestV1SignECDSA(t *testing.T) {
	key := testutil.ECKey(t)
	testV1RoundTrip(t, key, testutil.Cert(t, key, "v1-test"))
}

func TestV1ManifestFormat(t *testing.T) {
	apkBytes := makeTestAPK(t)
	ds := datasource.NewBytes(apkBytes)
	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := zippkg.ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}

	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "v1-test")

	out, err := Sign(ds, entries, &SignerConfig{PrivateKey: key, Cert: cert})
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(out.Manifest, []byte("Manifest-Version: 1.0\r\n")) {
		t.Error("manifest missing version header")
	}
	if !bytes.Contains(out.Manifest, []byte("SHA-256-Digest: ")) {
		t.Error("manifest missing digest entries")
	}
	if !bytes.Contains(out.SF, []byte("SHA-256-Digest-Manifest: ")) {
		t.Error("SF missing whole-manifest digest")
	}
	if out.Extension != ".RSA" {
		t.Errorf("expected .RSA extension, got %s", out.Extension)
	}
}
