// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package algo encodes the SignatureAlgorithm table from apksig (apk/v2/v3).
// Each algorithm carries its on-wire ID, content-digest algorithm, and the
// JCA-style metadata translated to crypto/* primitives.
package algo

import (
	"crypto"
	//lint:ignore SA1019 Older APKs can have DSA signatures that we still verify.
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

// ContentDigest enumerates per-chunk digest algorithms.
type ContentDigest int

const (
	ChunkedSHA256 ContentDigest = iota
	ChunkedSHA512
	VerityChunkedSHA256
)

// Hash returns a new hash for the digest, or nil if the digest is unknown.
func (c ContentDigest) Hash() hash.Hash {
	switch c {
	case ChunkedSHA256, VerityChunkedSHA256:
		return sha256.New()
	case ChunkedSHA512:
		return sha512.New()
	}
	return nil
}

// Size returns the length of the digest in bytes, or 0 if it is unknown.
func (c ContentDigest) Size() int {
	switch c {
	case ChunkedSHA256, VerityChunkedSHA256:
		return 32
	case ChunkedSHA512:
		return 64
	}
	return 0
}

// SigID matches V2/V3 SIGNATURE_* constants.
type SigID uint32

const (
	SigRSAPSSSHA256         SigID = 0x0101
	SigRSAPSSSHA512         SigID = 0x0102
	SigRSAPKCS1SHA256       SigID = 0x0103
	SigRSAPKCS1SHA512       SigID = 0x0104
	SigECDSASHA256          SigID = 0x0201
	SigECDSASHA512          SigID = 0x0202
	SigDSASHA256            SigID = 0x0301
	SigVerityRSAPKCS1SHA256 SigID = 0x0421
	SigVerityECDSASHA256    SigID = 0x0423
	SigVerityDSASHA256      SigID = 0x0425
)

// Algorithm describes how to compute and verify a single signature.
type Algorithm struct {
	ID            SigID
	ContentDigest ContentDigest
	HashFunc      crypto.Hash
	IsRSAPSS      bool
	IsECDSA       bool
	IsDSA         bool
}

// All returns the set of supported algorithms in stable order.
func All() []Algorithm {
	return []Algorithm{
		{SigRSAPSSSHA256, ChunkedSHA256, crypto.SHA256, true, false, false},
		{SigRSAPSSSHA512, ChunkedSHA512, crypto.SHA512, true, false, false},
		{SigRSAPKCS1SHA256, ChunkedSHA256, crypto.SHA256, false, false, false},
		{SigRSAPKCS1SHA512, ChunkedSHA512, crypto.SHA512, false, false, false},
		{SigECDSASHA256, ChunkedSHA256, crypto.SHA256, false, true, false},
		{SigECDSASHA512, ChunkedSHA512, crypto.SHA512, false, true, false},
		{SigDSASHA256, ChunkedSHA256, crypto.SHA256, false, false, true},
		{SigVerityRSAPKCS1SHA256, VerityChunkedSHA256, crypto.SHA256, false, false, false},
		{SigVerityECDSASHA256, VerityChunkedSHA256, crypto.SHA256, false, true, false},
		{SigVerityDSASHA256, VerityChunkedSHA256, crypto.SHA256, false, false, true},
	}
}

// ByID looks up an Algorithm by its on-wire ID.
func ByID(id SigID) (Algorithm, bool) {
	for _, a := range All() {
		if a.ID == id {
			return a, true
		}
	}
	return Algorithm{}, false
}

// Verify performs a signature verification according to a.
func (a Algorithm) Verify(pub interface{}, signed, sig []byte) error {
	h := a.HashFunc.New()
	h.Write(signed)
	digest := h.Sum(nil)
	switch {
	case a.IsRSAPSS:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("RSA-PSS expects *rsa.PublicKey, got %T", pub)
		}
		return rsa.VerifyPSS(rsaPub, a.HashFunc, digest, sig, &rsa.PSSOptions{
			SaltLength: a.HashFunc.Size(),
			Hash:       a.HashFunc,
		})
	case a.IsECDSA:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("ECDSA expects *ecdsa.PublicKey, got %T", pub)
		}
		if !ecdsa.VerifyASN1(ecPub, digest, sig) {
			return errors.New("ECDSA signature mismatch")
		}
		return nil
	case a.IsDSA:
		dsaPub, ok := pub.(*dsa.PublicKey)
		if !ok {
			return fmt.Errorf("DSA expects *dsa.PublicKey, got %T", pub)
		}
		r, s, err := decodeDSASig(sig)
		if err != nil {
			return err
		}
		if !dsa.Verify(dsaPub, digest, r, s) {
			return errors.New("DSA signature mismatch")
		}
		return nil
	default: // RSA PKCS#1 v1.5
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("RSA-PKCS1 expects *rsa.PublicKey, got %T", pub)
		}
		return rsa.VerifyPKCS1v15(rsaPub, a.HashFunc, digest, sig)
	}
}

// decodeDSASig parses an ASN.1 DER sequence of two integers (r, s).
func decodeDSASig(sig []byte) (r, s *big.Int, err error) {
	var dsaSig struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(sig, &dsaSig)
	if err != nil {
		return nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("DSA: trailing data")
	}
	return dsaSig.R, dsaSig.S, nil
}

// Sign asks the signer to sign the digest and checks the result against
// its public key. The certificate on a PIV card can outlive its key.
func (a Algorithm) Sign(key crypto.Signer, signed []byte) ([]byte, error) {
	if a.IsDSA {
		return nil, errors.New("DSA signing is unsupported")
	}
	var opts crypto.SignerOpts = a.HashFunc
	if a.IsRSAPSS {
		opts = &rsa.PSSOptions{SaltLength: a.HashFunc.Size(), Hash: a.HashFunc}
	}
	h := a.HashFunc.New()
	h.Write(signed)
	sig, err := key.Sign(rand.Reader, h.Sum(nil), opts)
	if err != nil {
		return nil, fmt.Errorf("sign digest: %w", err)
	}
	if err := a.Verify(key.Public(), signed, sig); err != nil {
		return nil, fmt.Errorf("signature does not match the public key: %w", err)
	}
	return sig, nil
}

// PickAlgorithm selects the APK signature algorithm from the public key.
func PickAlgorithm(key crypto.Signer) (Algorithm, error) {
	switch key.Public().(type) {
	case *rsa.PublicKey:
		a, _ := ByID(SigRSAPKCS1SHA256)
		return a, nil
	case *ecdsa.PublicKey:
		a, _ := ByID(SigECDSASHA256)
		return a, nil
	}
	return Algorithm{}, fmt.Errorf("unsupported public key type %T", key.Public())
}
