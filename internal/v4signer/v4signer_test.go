// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package v4signer

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apksigblock"
	"pxy.se/go/apk-piv-sign/internal/apkwriter"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/digest"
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
	res, err := v4pkg.Verify(idsig, datasource.NewBytes(apk))
	if err != nil {
		t.Fatalf("Verify: %v", err)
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
	// The size stays the same here, and only the root hash can tell.
	tampered := bytes.Clone(apk)
	tampered[100] ^= 0xff
	res, err := v4pkg.Verify(idsig, datasource.NewBytes(tampered))
	if res.Verified || err == nil || !strings.Contains(err.Error(), "root hash") {
		t.Errorf("verified %t, error %v", res.Verified, err)
	}
}

// makeIDSig signs the given content digests, whether or not they are right. The
// ones after the first go in v4.1 blocks.
func makeIDSig(t *testing.T, apk []byte, key *rsa.PrivateKey, cert *x509.Certificate, apkDigests ...[]byte) []byte {
	t.Helper()
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	root := digest.VeritySaltedRootHash(apk, nil)
	pubKey, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var infos []byte
	for i, d := range apkDigests {
		sig, err := a.Sign(key, buildSignedData(int64(len(apk)), hashAlgSHA256, log2BlockSize, nil, root, d, cert.Raw, nil))
		if err != nil {
			t.Fatal(err)
		}
		info := encodeSigningInfo(d, cert.Raw, nil, pubKey, uint32(a.ID), sig)
		if i == 0 {
			infos = info
		} else {
			infos = appendLP(appendU32(infos, apksigblock.IDV31Signature), info)
		}
	}
	idsig := appendLP(appendU32(nil, 2), encodeHashingInfo(hashAlgSHA256, log2BlockSize, nil, root))
	return appendLP(idsig, infos)
}

// Android picks the content digest by a fixed order and not by the algorithm of
// the v4 signature.
func TestV4DigestPriority(t *testing.T) {
	src, key, cert := makeSignedAPK(t, false)
	for _, tc := range []struct {
		name string
		ids  []algo.SigID
		want algo.SigID
	}{
		{"SHA-256", []algo.SigID{algo.SigRSAPKCS1SHA256}, algo.SigRSAPKCS1SHA256},
		{"verity", []algo.SigID{algo.SigRSAPKCS1SHA256, algo.SigVerityRSAPKCS1SHA256}, algo.SigVerityRSAPKCS1SHA256},
		{"SHA-512", []algo.SigID{algo.SigRSAPKCS1SHA512, algo.SigVerityRSAPKCS1SHA256, algo.SigRSAPKCS1SHA256}, algo.SigRSAPKCS1SHA512},
	} {
		for _, v3 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s v3=%t", tc.name, v3), func(t *testing.T) {
				cfg := &signer.SignerConfig{PrivateKey: key, Certs: []*x509.Certificate{cert}}
				for _, id := range tc.ids {
					a, _ := algo.ByID(id)
					cfg.Algorithms = append(cfg.Algorithms, a)
				}
				w := &apkwriter.SignedAPKWriter{Src: datasource.NewBytes(src), Signers: []*signer.SignerConfig{cfg}, SkipV2: v3}
				if v3 {
					w.V3MinSdk, w.V3MaxSdk = 28, 0x7fffffff
				}
				var out bytes.Buffer
				if err := w.Write(&out); err != nil {
					t.Fatal(err)
				}
				apk := datasource.NewBytes(out.Bytes())
				for _, id := range tc.ids {
					a, _ := algo.ByID(id)
					d, err := readContentDigest(apk, a)
					if err != nil {
						t.Fatal(err)
					}
					res, err := v4pkg.Verify(makeIDSig(t, out.Bytes(), key, cert, d), apk)
					if res.Verified != (id == tc.want) || res.Verified != (err == nil) {
						t.Errorf("digest of algorithm %#x: verified %t, error %v", uint32(id), res.Verified, err)
					}
				}
			})
		}
	}
}

// The v4 signature has to be by the only signer of the APK.
func TestV4OtherSigner(t *testing.T) {
	src, key, cert := makeSignedAPK(t, false)
	_, otherKey, otherCert := makeSignedAPK(t, false)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	own := &signer.SignerConfig{PrivateKey: key, Certs: []*x509.Certificate{cert}, Algorithms: []algo.Algorithm{a}}
	other := &signer.SignerConfig{PrivateKey: otherKey, Certs: []*x509.Certificate{otherCert}, Algorithms: []algo.Algorithm{a}}
	for _, tc := range []struct {
		name    string
		v3      bool
		signers []*signer.SignerConfig
		want    string
	}{
		{"v2", false, []*signer.SignerConfig{other}, "certificate"},
		{"v3", true, []*signer.SignerConfig{other}, "certificate"},
		{"two signers", false, []*signer.SignerConfig{own, other}, "one signer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &apkwriter.SignedAPKWriter{Src: datasource.NewBytes(src), Signers: tc.signers, SkipV2: tc.v3}
			if tc.v3 {
				w.V3MinSdk, w.V3MaxSdk = 28, 0x7fffffff
			}
			var out bytes.Buffer
			if err := w.Write(&out); err != nil {
				t.Fatal(err)
			}
			apk := datasource.NewBytes(out.Bytes())
			idsig, err := Sign(apk, &Config{PrivateKey: key, Cert: cert, Algorithm: a})
			if err != nil {
				t.Fatal(err)
			}
			res, err := v4pkg.Verify(idsig, apk)
			if res.Verified || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("verified %t, error %v", res.Verified, err)
			}
		})
	}

	t.Run("v4.1", func(t *testing.T) {
		b, key, cert := makeSignedAPK(t, true)
		apk := datasource.NewBytes(b)
		idsig, err := Sign(apk, &Config{
			PrivateKey: key, Cert: cert, Algorithm: a,
			V41PrivateKey: otherKey, V41Cert: otherCert, V41Algorithm: a,
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := v4pkg.Verify(idsig, apk)
		if err != nil || !res.Verified || len(res.ExtraBlocks) != 1 {
			t.Fatalf("result %+v, error %v", res, err)
		}
		if eb := res.ExtraBlocks[0]; eb.Verified || !strings.Contains(eb.Error, "certificate") {
			t.Errorf("verified %t, error %q", eb.Verified, eb.Error)
		}
	})
}

// A valid signature over the right root hash still needs the content digest
// from the signing block of the APK.
func TestV4WrongAPKDigest(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, true)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	src := datasource.NewBytes(apk)
	right, err := readContentDigest(src, a)
	if err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, len(right))
	verify := func(first, extra []byte) (*v4pkg.Result, error) {
		return v4pkg.Verify(makeIDSig(t, apk, key, cert, first, extra), src)
	}

	if res, err := verify(right, right); err != nil || !res.Verified || len(res.ExtraBlocks) != 1 || !res.ExtraBlocks[0].Verified {
		t.Fatalf("result %+v, error %v", res, err)
	}
	if res, err := verify(wrong, right); res.Verified || err == nil || !strings.Contains(err.Error(), "APK digest") {
		t.Errorf("v4: verified %t, error %v", res.Verified, err)
	}
	res, err := verify(right, wrong)
	if err != nil || !res.Verified || len(res.ExtraBlocks) != 1 {
		t.Fatalf("result %+v, error %v", res, err)
	}
	if eb := res.ExtraBlocks[0]; eb.Verified || !strings.Contains(eb.Error, "APK digest") {
		t.Errorf("v4.1: verified %t, error %q", eb.Verified, eb.Error)
	}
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

	res, err := v4pkg.Verify(idsig, datasource.NewBytes(apk))
	if err != nil {
		t.Fatalf("Verify: %v", err)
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
	res, err := v4pkg.Verify(idsig, datasource.NewBytes(apk))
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

// The signature doesn't cover the public key next to it, which has to be the
// one in the certificate.
func TestV4PublicKeyMismatch(t *testing.T) {
	apk, key, cert := makeSignedAPK(t, true)
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	idsig, err := Sign(datasource.NewBytes(apk), &Config{
		PrivateKey: key, Cert: cert, Algorithm: a,
		V41PrivateKey: key, V41Cert: cert, V41Algorithm: a,
	})
	if err != nil {
		t.Fatal(err)
	}
	encode := func(key *rsa.PrivateKey) []byte {
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	own, other := encode(key), encode(testutil.RSAKey(t))
	if len(own) != len(other) {
		t.Fatal("the keys differ in length")
	}
	// The length before the key tells the field from the key in the certificate.
	field := append(binary.LittleEndian.AppendUint32(nil, uint32(len(own))), own...)
	first, last := bytes.Index(idsig, field), bytes.LastIndex(idsig, field)
	if first < 0 || first == last {
		t.Fatal("expected the public key in both blocks")
	}

	for _, tc := range []struct {
		name  string
		at    int
		key   []byte
		extra bool
		want  string
	}{
		{"v4", first, other, false, "public key mismatch"},
		{"v4.1", last, other, true, "public key mismatch"},
		{"malformed v4", first, make([]byte, len(own)), false, "parse public key"},
		{"malformed v4.1", last, make([]byte, len(own)), true, "parse public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := bytes.Clone(idsig)
			copy(changed[tc.at+4:], tc.key)
			res, err := v4pkg.Verify(changed, datasource.NewBytes(apk))
			if !tc.extra {
				if res.Verified || err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("verified %t, error %v", res.Verified, err)
				}
				return
			}
			if err != nil || !res.Verified || len(res.ExtraBlocks) != 1 {
				t.Fatalf("result %+v, error %v", res, err)
			}
			if eb := res.ExtraBlocks[0]; eb.Verified || !strings.Contains(eb.Error, tc.want) {
				t.Errorf("verified %t, error %q", eb.Verified, eb.Error)
			}
		})
	}
}
