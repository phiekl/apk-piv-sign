// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package v4 implements APK Signature Scheme v4 verification.
//
// v4 is shipped as a separate ".idsig" file alongside the APK. Layout:
//
//	uint32 LE version (must be 2)
//	bytes  hashingInfo  (length-prefixed; see below)
//	bytes  signingInfos (length-prefixed; see below)
//
// hashingInfo:
//
//	uint32 LE hashAlgorithm   (1 = SHA-256)
//	uint8     log2BlockSize   (12 → 4096-byte pages)
//	bytes     salt            (length-prefixed; empty from apksigner)
//	bytes     rawRootHash     (length-prefixed; salted digest of top page)
//
// signingInfo (the canonical, mandatory entry):
//
//	bytes apkDigest          (length-prefixed; matches v3 content digest)
//	bytes certificateDER     (length-prefixed; signer X.509)
//	bytes additionalData     (length-prefixed; usually empty)
//	bytes publicKeyDER       (length-prefixed; SPKI matches certificateDER)
//	uint32 LE signatureAlgorithmId
//	bytes signature          (length-prefixed)
//
// The signature is computed over the canonical "signed-data" byte sequence
// described in V4Signature.getSignedData() in apksig.
package v4

import (
	"bytes"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apksigblock"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/digest"
	v2pkg "pxy.se/go/apk-piv-sign/internal/verifier/v2"
	v3pkg "pxy.se/go/apk-piv-sign/internal/verifier/v3"
	"pxy.se/go/apk-piv-sign/internal/x509util"
	zippkg "pxy.se/go/apk-piv-sign/internal/zip"
)

// SigningInfoBlock is the outcome for one v4.1 signature. Error tells why
// Verified is false.
type SigningInfoBlock struct {
	BlockID       uint32
	APKDigest     []byte
	Cert          *x509.Certificate
	SignatureAlgo algo.SigID
	Verified      bool
	Error         string
}

// Result is the outcome of v4 verification. Verified is only about the first
// signature, which belongs to the v3 or v2 signature of the APK. It stays true
// when a v4.1 signature is invalid, and callers have to check Verified of each
// entry in ExtraBlocks too.
type Result struct {
	Verified           bool
	HashAlgorithm      int
	Log2BlockSize      byte
	Salt               []byte
	RawRootHash        []byte
	APKDigest          []byte
	Cert               *x509.Certificate
	SignatureAlgorithm algo.SigID
	Errors             []string
	// ExtraBlocks has the v4.1 signatures, which belong to the v3.1 signature.
	ExtraBlocks []SigningInfoBlock
}

// Only these are defined for the Merkle tree.
const (
	hashAlgSHA256 uint32 = 1
	log2BlockSize byte   = 12
)

// Verify checks a v4 .idsig blob and that it belongs to apk. The signatures
// cover the root of a Merkle tree over the whole APK, and the content digest
// from the signing block of the APK. The signer must be the same as there. The
// error is about the first signature, and the result has those of v4.1.
func Verify(idsig []byte, apk datasource.DataSource) (*Result, error) {
	apkFileSize := apk.Size()
	res := &Result{}
	r := newLEReader(idsig)
	version, err := r.u32()
	if err != nil {
		return res, fmt.Errorf("v4: version: %w", err)
	}
	if version != 2 {
		return res, fmt.Errorf("v4: unsupported version %d", version)
	}
	hashingInfoBytes, err := r.lpBytes()
	if err != nil {
		return res, fmt.Errorf("v4: hashingInfo: %w", err)
	}
	signingInfosBytes, err := r.lpBytes()
	if err != nil {
		return res, fmt.Errorf("v4: signingInfos: %w", err)
	}

	// Parse hashingInfo
	hr := newLEReader(hashingInfoBytes)
	hashAlg, err := hr.u32()
	if err != nil {
		return res, fmt.Errorf("hashingInfo.hashAlg: %w", err)
	}
	log2bs, err := hr.u8()
	if err != nil {
		return res, fmt.Errorf("hashingInfo.log2BlockSize: %w", err)
	}
	salt, err := hr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("hashingInfo.salt: %w", err)
	}
	rootHash, err := hr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("hashingInfo.rootHash: %w", err)
	}
	res.HashAlgorithm = int(hashAlg)
	res.Log2BlockSize = log2bs
	res.Salt = salt
	res.RawRootHash = rootHash

	if hashAlg != hashAlgSHA256 || log2bs != log2BlockSize {
		return res, fmt.Errorf("v4: unsupported hash algorithm %d or block size 2^%d", hashAlg, log2bs)
	}
	apkBytes, err := datasource.ReadAll(apk)
	if err != nil {
		return res, fmt.Errorf("v4: read APK: %w", err)
	}
	if !bytes.Equal(digest.VeritySaltedRootHash(apkBytes, salt), rootHash) {
		return res, errors.New("v4: the root hash does not match the APK")
	}
	eocd, err := zippkg.FindEOCD(apk)
	if err != nil {
		return res, fmt.Errorf("v4: EOCD: %w", err)
	}
	block, err := apksigblock.Find(apk, eocd)
	if err != nil {
		return res, fmt.Errorf("v4: APK Signing Block: %w", err)
	}

	// Parse mandatory SigningInfo (first entry of signingInfos)
	sr := newLEReader(signingInfosBytes)
	apkDigest, err := sr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("signingInfo.apkDigest: %w", err)
	}
	certDER, err := sr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("signingInfo.certificate: %w", err)
	}
	additionalData, err := sr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("signingInfo.additionalData: %w", err)
	}
	publicKeyDER, err := sr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("signingInfo.publicKey: %w", err)
	}
	sigAlgID, err := sr.u32()
	if err != nil {
		return res, fmt.Errorf("signingInfo.sigAlgID: %w", err)
	}
	signature, err := sr.lpBytes()
	if err != nil {
		return res, fmt.Errorf("signingInfo.signature: %w", err)
	}
	res.APKDigest = apkDigest
	res.SignatureAlgorithm = algo.SigID(sigAlgID)

	cert, err := x509util.ParseCertificate(certDER)
	if err != nil {
		return res, fmt.Errorf("parse cert: %w", err)
	}
	res.Cert = cert

	a, ok := algo.ByID(algo.SigID(sigAlgID))
	if !ok {
		return res, fmt.Errorf("unsupported sig algorithm %#x", sigAlgID)
	}
	signedData := buildSignedData(apkFileSize, hashAlg, log2bs, salt, rootHash, apkDigest, certDER, additionalData)
	if err := a.Verify(cert.PublicKey, signedData, signature); err != nil {
		return res, fmt.Errorf("verify signature: %w", err)
	}
	if err := checkPublicKey(publicKeyDER, cert); err != nil {
		return res, err
	}
	schemeID := apksigblock.IDV3Signature
	if block.FindPair(schemeID) == nil {
		schemeID = apksigblock.IDV2Signature
	}
	if err := checkAPKSigner(block, schemeID, cert, apkDigest); err != nil {
		return res, err
	}
	res.Verified = true

	// Parse additional SigningInfoBlocks (v4.1 dual-signer).
	for sr.off < len(sr.b) {
		blockID, err := sr.u32()
		if err != nil {
			break
		}
		blockSIBytes, err := sr.lpBytes()
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("v4.1 block %#x: %v", blockID, err))
			break
		}
		eb := SigningInfoBlock{BlockID: blockID}

		bir := newLEReader(blockSIBytes)
		biAPKDigest, err := bir.lpBytes()
		if err != nil {
			eb.Error = fmt.Sprintf("apkDigest: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}
		biCertDER, err := bir.lpBytes()
		if err != nil {
			eb.Error = fmt.Sprintf("certificate: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}
		biAdditional, err := bir.lpBytes()
		if err != nil {
			eb.Error = fmt.Sprintf("additionalData: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}
		biPubKeyDER, err := bir.lpBytes()
		if err != nil {
			eb.Error = fmt.Sprintf("publicKey: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}
		biSigAlgID, err := bir.u32()
		if err != nil {
			eb.Error = fmt.Sprintf("sigAlgID: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}
		biSignature, err := bir.lpBytes()
		if err != nil {
			eb.Error = fmt.Sprintf("signature: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}

		biCert, err := x509util.ParseCertificate(biCertDER)
		if err != nil {
			eb.Error = fmt.Sprintf("parse cert: %v", err)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}

		eb.APKDigest = biAPKDigest
		eb.Cert = biCert
		eb.SignatureAlgo = algo.SigID(biSigAlgID)

		biAlg, ok := algo.ByID(algo.SigID(biSigAlgID))
		if !ok {
			eb.Error = fmt.Sprintf("unsupported sig algorithm %#x", biSigAlgID)
			res.ExtraBlocks = append(res.ExtraBlocks, eb)
			continue
		}

		biSignedData := buildSignedData(apkFileSize, uint32(res.HashAlgorithm), res.Log2BlockSize, res.Salt, res.RawRootHash, biAPKDigest, biCertDER, biAdditional)
		if err := biAlg.Verify(biCert.PublicKey, biSignedData, biSignature); err != nil {
			eb.Error = fmt.Sprintf("verify signature: %v", err)
		} else if err := checkPublicKey(biPubKeyDER, biCert); err != nil {
			eb.Error = err.Error()
		} else if err := checkAPKSigner(block, blockID, biCert, biAPKDigest); err != nil {
			eb.Error = err.Error()
		} else {
			eb.Verified = true
		}

		res.ExtraBlocks = append(res.ExtraBlocks, eb)
	}

	return res, nil
}

// digestOrder is the order in which Android picks the content digest for v4 when
// the APK has several. It doesn't depend on the algorithm of the v4 signature.
var digestOrder = []algo.ContentDigest{algo.ChunkedSHA512, algo.VerityChunkedSHA256, algo.ChunkedSHA256}

// checkAPKSigner reports an error if the signature of the APK with the given ID
// is not by cert alone, or if apkDigest is not the content digest that Android
// picks from it.
func checkAPKSigner(block *apksigblock.Block, id uint32, cert *x509.Certificate, apkDigest []byte) error {
	pair := block.FindPair(id)
	if pair == nil {
		return fmt.Errorf("the APK has no signature with ID %#x", id)
	}
	var verified bool
	var signers int
	var certs []*x509.Certificate
	var digests map[algo.ContentDigest][]byte
	switch id {
	case apksigblock.IDV2Signature:
		res, err := v2pkg.Verify(pair.Value)
		if err != nil {
			return err
		}
		verified, signers, digests = res.Verified, len(res.Signers), res.AlgorithmDigests
		if signers == 1 {
			certs = res.Signers[0].Certs
		}
	case apksigblock.IDV3Signature, apksigblock.IDV31Signature:
		res, err := v3pkg.Verify(pair.Value)
		if err != nil {
			return err
		}
		verified, signers, digests = res.Verified, len(res.Signers), res.AlgorithmDigests
		if signers == 1 {
			certs = res.Signers[0].Certs
		}
	default:
		return fmt.Errorf("unsupported signature ID %#x", id)
	}
	if signers != 1 {
		return fmt.Errorf("expected one signer in the signature with ID %#x, got %d", id, signers)
	}
	if !verified {
		return fmt.Errorf("the signature with ID %#x is not valid", id)
	}
	if len(certs) == 0 || !cert.Equal(certs[0]) {
		return fmt.Errorf("the certificate is not the one in the signature with ID %#x", id)
	}
	for _, d := range digestOrder {
		if want, ok := digests[d]; ok {
			if !bytes.Equal(apkDigest, want) {
				return fmt.Errorf("the APK digest does not match the signature with ID %#x", id)
			}
			return nil
		}
	}
	return fmt.Errorf("the signature with ID %#x has no supported content digest", id)
}

// checkPublicKey reports an error if der is not the public key of cert. Both
// are encoded here, as der may encode the same key differently.
func checkPublicKey(der []byte, cert *x509.Certificate) error {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	recordSPKI, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	certSPKI, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("marshal cert pubkey: %w", err)
	}
	if !bytes.Equal(certSPKI, recordSPKI) {
		return errors.New("public key mismatch between certificate and signing info")
	}
	return nil
}

// buildSignedData reproduces V4Signature.getSignedData() byte-for-byte.
func buildSignedData(fileSize int64, hashAlg uint32, log2bs byte, salt, rootHash, apkDigest, certDER, additional []byte) []byte {
	size := 4 + 8 + 4 + 1 + // size + fileSize + hashAlg + log2bs
		4 + len(salt) +
		4 + len(rootHash) +
		4 + len(apkDigest) +
		4 + len(certDER) +
		4 + len(additional)
	out := make([]byte, 0, size)
	var u32buf [4]byte
	binary.LittleEndian.PutUint32(u32buf[:], uint32(size))
	out = append(out, u32buf[:]...)
	var u64buf [8]byte
	binary.LittleEndian.PutUint64(u64buf[:], uint64(fileSize))
	out = append(out, u64buf[:]...)
	binary.LittleEndian.PutUint32(u32buf[:], hashAlg)
	out = append(out, u32buf[:]...)
	out = append(out, log2bs)
	out = appendLP(out, salt)
	out = appendLP(out, rootHash)
	out = appendLP(out, apkDigest)
	out = appendLP(out, certDER)
	out = appendLP(out, additional)
	return out
}

func appendLP(dst, b []byte) []byte {
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(b)))
	dst = append(dst, sz[:]...)
	dst = append(dst, b...)
	return dst
}

// leReader is a small stateful parser. It is separate from internal/buf, as v4
// has uint8 fields.
type leReader struct {
	b   []byte
	off int
}

func newLEReader(b []byte) *leReader { return &leReader{b: b} }

func (r *leReader) u8() (byte, error) {
	if r.off+1 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}

func (r *leReader) u32() (uint32, error) {
	if r.off+4 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.LittleEndian.Uint32(r.b[r.off : r.off+4])
	r.off += 4
	return v, nil
}

func (r *leReader) lpBytes() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if r.off+int(n) > len(r.b) {
		return nil, errors.New("v4: lp overflow")
	}
	out := append([]byte(nil), r.b[r.off:r.off+int(n)]...)
	r.off += int(n)
	return out, nil
}
