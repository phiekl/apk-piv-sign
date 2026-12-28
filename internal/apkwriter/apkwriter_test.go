// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package apkwriter

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apkverifier"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/signer"
	"pxy.se/go/apk-piv-sign/internal/testutil"
)

// makeUnsignedAPK builds an in-memory unsigned APK fixture.
func makeUnsignedAPK(t *testing.T) []byte {
	t.Helper()
	return testutil.Zip(t, map[string][]byte{
		"AndroidManifest.xml": []byte("<manifest/>"),
		"classes.dex":         bytes.Repeat([]byte{0x42}, 1024),
		"resources.arsc":      bytes.Repeat([]byte{0x10}, 256),
	})
}

// makeKeyAndCert builds a self-signed cert + private key for testing.
func makeKeyAndCert(t *testing.T, useECDSA bool) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	var key crypto.Signer
	if useECDSA {
		key = testutil.ECKey(t)
	} else {
		key = testutil.RSAKey(t)
	}
	return key, testutil.Cert(t, key, "test")
}

func TestRoundTrip_V2_RSA(t *testing.T) {
	apk := makeUnsignedAPK(t)
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{
		Src:     datasource.NewBytes(apk),
		Signers: []*signer.SignerConfig{cfg},
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.V2Verified {
		t.Errorf("v2 should verify; errors=%v", res.Errors)
	}
}

func TestRoundTrip_V3_ECDSA(t *testing.T) {
	apk := makeUnsignedAPK(t)
	priv, cert := makeKeyAndCert(t, true)
	a, _ := algo.ByID(algo.SigECDSASHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{
		Src: datasource.NewBytes(apk), Signers: []*signer.SignerConfig{cfg},
		V3MinSdk: 28, V3MaxSdk: 0x7fffffff,
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatal(err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !res.V2Verified || !res.V3Verified {
		t.Errorf("v2=%v v3=%v errors=%v", res.V2Verified, res.V3Verified, res.Errors)
	}
}

func TestRoundTrip_V31_DualBlock(t *testing.T) {
	apk := makeUnsignedAPK(t)
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{
		Src: datasource.NewBytes(apk), Signers: []*signer.SignerConfig{cfg},
		V3MinSdk: 28, V3MaxSdk: 0x7fffffff,
		V31MinSdk: 33, V31MaxSdk: 0x7fffffff,
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatal(err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !res.V2Verified || !res.V3Verified || !res.V31Verified {
		t.Errorf("v2=%v v3=%v v3.1=%v", res.V2Verified, res.V3Verified, res.V31Verified)
	}
	// v3 max should be capped at v3.1 min - 1.
	if len(res.V3.Signers) > 0 && res.V3.Signers[0].MaxSDK != 32 {
		t.Errorf("expected v3 maxSdk=32, got %d", res.V3.Signers[0].MaxSDK)
	}
}

// TestSignerCertSurvivesRoundTrip ensures the certificate digest in the signed
// APK matches the input cert byte-for-byte (no rewriting).
func TestSignerCertSurvivesRoundTrip(t *testing.T) {
	apk := makeUnsignedAPK(t)
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{Src: datasource.NewBytes(apk), Signers: []*signer.SignerConfig{cfg}}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatal(err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SignerCerts) == 0 {
		t.Fatal("no signer certs returned")
	}
	if !bytes.Equal(res.SignerCerts[0], cert.Raw) {
		t.Errorf("cert bytes differ; raw mismatch len got=%d want=%d",
			len(res.SignerCerts[0]), len(cert.Raw))
	}
}

func TestAlign_VerifiesAfterSigning(t *testing.T) {
	apk := makeUnsignedAPK(t)
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{
		Src:     datasource.NewBytes(apk),
		Signers: []*signer.SignerConfig{cfg},
		Align:   true,
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatalf("Write: %v", err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.V2Verified {
		t.Errorf("v2 should verify after alignment; errors=%v", res.Errors)
	}
}

func TestAlign_DataOffsetAlignment(t *testing.T) {
	// The data offsets of such short names are likely to need padding.
	apk := testutil.Zip(t, map[string][]byte{"a": []byte("hello"), "ab": []byte("world")})
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	wr := &SignedAPKWriter{
		Src:     datasource.NewBytes(apk),
		Signers: []*signer.SignerConfig{cfg},
		Align:   true,
	}
	var out bytes.Buffer
	if err := wr.Write(&out); err != nil {
		t.Fatal(err)
	}
	res, err := apkverifier.Verify(datasource.NewBytes(out.Bytes()))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.V2Verified {
		t.Errorf("v2 should verify; errors=%v", res.Errors)
	}
}

// Every scheme has to reject an APK that changed after it was signed.
func TestTamperedAPK(t *testing.T) {
	priv, cert := makeKeyAndCert(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &signer.SignerConfig{
		PrivateKey: priv, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	w := &SignedAPKWriter{
		Src: datasource.NewBytes(makeUnsignedAPK(t)), Signers: []*signer.SignerConfig{cfg},
		V3MinSdk: 28, V3MaxSdk: 0x7fffffff,
		V31MinSdk: 33, V31MaxSdk: 0x7fffffff,
	}
	var out bytes.Buffer
	if err := w.Write(&out); err != nil {
		t.Fatal(err)
	}
	signed := out.Bytes()
	for _, tampered := range []bool{false, true} {
		if tampered {
			// The byte is in the file data, well before the signing block.
			signed[100] ^= 0xff
		}
		res, err := apkverifier.Verify(datasource.NewBytes(signed))
		if err != nil {
			t.Fatal(err)
		}
		if res.V2Verified == tampered || res.V3Verified == tampered || res.V31Verified == tampered {
			t.Errorf("tampered %t: v2=%t v3=%t v3.1=%t errors=%v", tampered,
				res.V2Verified, res.V3Verified, res.V31Verified, res.Errors)
		}
	}
}
