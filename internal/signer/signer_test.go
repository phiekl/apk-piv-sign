// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package signer

import (
	"crypto/x509"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/testutil"
)

func TestSignerPayloadV2_RSA(t *testing.T) {
	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "test")
	a, _ := algo.ByID(algo.SigRSAPKCS1SHA256)
	cfg := &SignerConfig{
		PrivateKey: key,
		Certs:      []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	digests := map[algo.ContentDigest][]byte{
		algo.ChunkedSHA256: make([]byte, 32),
	}
	payload, err := (Scheme{}).Payload(cfg, digests)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) < 100 {
		t.Errorf("payload too small: %d", len(payload))
	}
}

func TestSignerPayloadV3_ECDSA(t *testing.T) {
	key := testutil.ECKey(t)
	cert := testutil.Cert(t, key, "test")
	a, _ := algo.ByID(algo.SigECDSASHA256)
	cfg := &SignerConfig{
		PrivateKey: key,
		Certs:      []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	digests := map[algo.ContentDigest][]byte{
		algo.ChunkedSHA256: make([]byte, 32),
	}
	payload, err := (Scheme{MinSDK: 28, MaxSDK: 0x7fffffff}).Payload(cfg, digests)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) < 100 {
		t.Errorf("payload too small: %d", len(payload))
	}
}

func TestAssembleSigningBlock_AlignsTo4096(t *testing.T) {
	pairs := []Pair{{ID: 0x7109871a, Value: make([]byte, 1234)}}
	block := AssembleSigningBlock(pairs)
	if len(block)%4096 != 0 {
		t.Errorf("block size %d not aligned to 4096", len(block))
	}
	// Footer magic "APK Sig Block 42"
	magic := string(block[len(block)-16:])
	if magic != "APK Sig Block 42" {
		t.Errorf("bad magic: %q", magic)
	}
}

func TestSignerMissingDigest(t *testing.T) {
	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "test")
	a, _ := algo.ByID(algo.SigRSAPSSSHA512) // requires SHA-512 chunked digest
	cfg := &SignerConfig{
		PrivateKey: key, Certs: []*x509.Certificate{cert},
		Algorithms: []algo.Algorithm{a},
	}
	if _, err := (Scheme{}).Payload(cfg, map[algo.ContentDigest][]byte{}); err == nil {
		t.Error("expected error for missing digest")
	}
}
