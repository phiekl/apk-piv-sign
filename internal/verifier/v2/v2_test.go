// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package v2

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"strings"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/testutil"
)

func makeKeyCert(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key := testutil.RSAKey(t)
	return key, testutil.Cert(t, key, "v2-test")
}

func buildV2Block(t *testing.T, key *rsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	digest := make([]byte, 32)
	digestEntry := append(u32(uint32(a.ID)), lp(digest)...)
	signedData := lp(lp(digestEntry)) // digests slice = outer LP, each entry = LP(algId||LP(dg))
	signedData = append(signedData, lp(lp(cert.Raw))...)
	signedData = append(signedData, lp(nil)...) // empty attrs

	pubKey, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := a.Sign(key, signedData)
	if err != nil {
		t.Fatal(err)
	}
	// signatures slice: each entry is LP(algID || LP(sig)).
	sigEntry := append(u32(uint32(a.ID)), lp(sig)...)
	signatures := lp(lp(sigEntry))

	signer := lp(signedData)
	signer = append(signer, signatures...)
	signer = append(signer, lp(pubKey)...)

	return lp(lp(signer))
}

func u32(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func lp(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.LittleEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func TestV2Verify_OK(t *testing.T) {
	key, cert := makeKeyCert(t)
	block := buildV2Block(t, key, cert)
	res, err := Verify(block)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || len(res.Signers) != 1 {
		t.Errorf("not verified: %+v", res)
	}
}

// A block can hold any certificate, and it has to be the one of the key that
// made the signature.
func TestV2Verify_OtherKey(t *testing.T) {
	_, cert := makeKeyCert(t)
	other, _ := makeKeyCert(t)
	res, err := Verify(buildV2Block(t, other, cert))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verified || len(res.Signers) != 1 {
		t.Fatalf("accepted a signature by another key: %+v", res)
	}
	if errs := strings.Join(res.Signers[0].Errors, "\n"); !strings.Contains(errs, "public key mismatch") {
		t.Errorf("unexpected errors %q", errs)
	}
}

func TestV2Verify_NoSigners(t *testing.T) {
	if _, err := Verify(lp(nil)); err == nil {
		t.Error("expected error on empty signers")
	}
}
