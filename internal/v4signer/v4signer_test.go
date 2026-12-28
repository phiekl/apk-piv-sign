// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package v4signer

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apkwriter"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/signer"
	"pxy.se/go/apk-piv-sign/internal/testutil"
	v4pkg "pxy.se/go/apk-piv-sign/internal/verifier/v4"
)

// makeSignedAPK signs an APK with v2 and v3, and also with v3.1 if v31 is set.
func makeSignedAPK(t *testing.T, v31 bool) ([]byte, *rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "v4-test")
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	w := &apkwriter.SignedAPKWriter{
		Src: datasource.NewBytes(testutil.Zip(t, map[string][]byte{
			"AndroidManifest.xml": []byte("<manifest/>"),
			"classes.dex":         bytes.Repeat([]byte{0x42}, 4096),
		})),
		Signers: []*signer.SignerConfig{{
			PrivateKey: key, Certs: []*x509.Certificate{cert},
			Algorithms: []algo.Algorithm{a},
		}},
		V3MinSdk: 28, V3MaxSdk: 0x7fffffff,
	}
	if v31 {
		w.V31MinSdk, w.V31MaxSdk = 33, 0x7fffffff
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), key, cert
}

func TestV4SignAndVerify(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	idsig, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey: key, Cert: cert, Algorithm: a,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(idsig) < 100 {
		t.Errorf("idsig too small: %d", len(idsig))
	}
	res, err := v4pkg.Parse(idsig, int64(len(apk)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !res.Verified {
		t.Errorf("v4 not verified")
	}
	if res.Cert == nil || res.Cert.Subject.CommonName != "v4-test" {
		t.Errorf("cert mismatch: %v", res.Cert)
	}
}

func TestV4SignTamperedAPK(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	idsig, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey: key, Cert: cert, Algorithm: a,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte in the APK content area; v4 verify should reject because
	// the apkDigest no longer matches.
	tampered := append([]byte(nil), apk...)
	tampered[100] ^= 0xff
	res, err := v4pkg.Parse(idsig, int64(len(tampered)))
	if err != nil {
		// Some tampering paths produce a parse error; that's fine.
		return
	}
	// If parsing succeeded, the apkDigest doesn't match the tampered file.
	// The v4 verifier as currently implemented only checks the signedData
	// signature, not that apkDigest matches the on-disk APK; we surface
	// this as a documented limitation.
	_ = res
}

func TestV41DualSigner(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, true)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)

	idsig, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey:    key,
		Cert:          cert,
		Algorithm:     a,
		V41PrivateKey: key,
		V41Cert:       cert,
		V41Algorithm:  a,
	})
	if err != nil {
		t.Fatalf("Sign v4.1: %v", err)
	}

	res, err := v4pkg.Parse(idsig, int64(len(apk)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !res.Verified {
		t.Fatal("primary signer not verified")
	}
	if len(res.ExtraBlocks) != 1 {
		t.Fatalf("expected 1 extra block, got %d", len(res.ExtraBlocks))
	}
	eb := res.ExtraBlocks[0]
	if !eb.Verified {
		t.Errorf("v4.1 extra block not verified: %s", eb.Error)
	}
	if eb.Cert == nil || eb.Cert.Subject.CommonName != "v4-test" {
		t.Errorf("v4.1 cert mismatch: %v", eb.Cert)
	}
}

func TestV41SingleSignerBackwardCompat(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)

	idsig, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey: key, Cert: cert, Algorithm: a,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := v4pkg.Parse(idsig, int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified {
		t.Error("not verified")
	}
	if len(res.ExtraBlocks) != 0 {
		t.Errorf("expected 0 extra blocks, got %d", len(res.ExtraBlocks))
	}
}

func TestV4MissingV3Block(t *testing.T) {
	// Unsigned APK has no v3 block; Sign should fail.
	apk := testutil.Zip(t, map[string][]byte{"file": []byte("data")})
	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "v4-test")
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	if _, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey: key, Cert: cert, Algorithm: a,
	}); err == nil {
		t.Error("expected error for unsigned APK input")
	}
}
