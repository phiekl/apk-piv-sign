// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package apkverifier verifies the v1, v2, v3 and v3.1 signatures of an APK.
// Only the tests use it and the packages in internal/verifier. The command
// checks each signature against the public key when it signs, and doesn't
// verify the finished APK.
//
// Every scheme that the APK has is checked and has its own result:
//  1. Verify the signatures in the v3.1, v3 and v2 blocks.
//  2. Recompute the content digests that these sign and compare them.
//  3. Verify the v1 signature, which is separate from the signing block.
package apkverifier

import (
	"bytes"
	"errors"
	"fmt"

	"pxy.se/go/apk-piv-sign/internal/algo"
	"pxy.se/go/apk-piv-sign/internal/apksigblock"
	"pxy.se/go/apk-piv-sign/internal/axml"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/digest"
	v1pkg "pxy.se/go/apk-piv-sign/internal/verifier/v1"
	v2pkg "pxy.se/go/apk-piv-sign/internal/verifier/v2"
	v3pkg "pxy.se/go/apk-piv-sign/internal/verifier/v3"
	zippkg "pxy.se/go/apk-piv-sign/internal/zip"
)

// Result has the outcome for each scheme. Verified is true when at least one of
// them is valid, even if another one isn't, but not when the APK supports
// platforms before Android 7 and has no valid v1 signature.
type Result struct {
	Verified    bool
	V1Verified  bool
	V2Verified  bool
	V3Verified  bool
	V31Verified bool
	V2          *v2pkg.Result
	V3          *v3pkg.Result
	V31         *v3pkg.Result
	V1          *v1pkg.Result
	Errors      []string
	Warnings    []string
	SignerCerts [][]byte // Encoded x509 of the apparent signer(s) (DER)
}

// Verify checks every signature scheme that it finds in ds. The result lists
// the SDK ranges of the v3 and v3.1 signers, which it does not compare with the
// platforms that the APK supports.
func Verify(ds datasource.DataSource) (*Result, error) {
	res := &Result{}
	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		return res, fmt.Errorf("EOCD: %w", err)
	}
	cdEntries, cdErr := zippkg.ParseCD(ds, eocd)
	if cdErr != nil {
		res.Warnings = append(res.Warnings, "CD parse: "+cdErr.Error())
	}
	block, err := apksigblock.Find(ds, eocd)
	if err != nil {
		// The APK can still have a v1 signature.
		res.Warnings = append(res.Warnings, "no APK Signing Block: "+err.Error())
	}
	beforeBlock := datasource.DataSource(nil)
	cd := datasource.DataSource(nil)
	var patchedEOCD []byte
	if block != nil {
		beforeBlock = ds.Slice(0, block.StartOffset)
		cd = ds.Slice(eocd.CDStartOffset, eocd.CDSize)
		patchedEOCD = append([]byte(nil), eocd.Bytes...)
		patchEOCDCDOffset(patchedEOCD, uint32(block.StartOffset))
	}

	if p := mayFindPair(block, apksigblock.IDV31Signature); p != nil {
		v31r, vErr := v3pkg.Verify(p.Value)
		res.V31 = v31r
		if vErr != nil {
			res.Errors = append(res.Errors, "v3.1: "+vErr.Error())
		}
		if v31r != nil && v31r.Verified {
			if err := verifyContentDigests(beforeBlock, cd, patchedEOCD, v31r.AlgorithmDigests); err != nil {
				res.Errors = append(res.Errors, "v3.1 content digest: "+err.Error())
			} else {
				res.V31Verified = true
			}
		}
	}
	if p := mayFindPair(block, apksigblock.IDV3Signature); p != nil {
		v3r, vErr := v3pkg.Verify(p.Value)
		res.V3 = v3r
		if vErr != nil {
			res.Errors = append(res.Errors, "v3: "+vErr.Error())
		}
		if v3r != nil && v3r.Verified {
			if err := verifyContentDigests(beforeBlock, cd, patchedEOCD, v3r.AlgorithmDigests); err != nil {
				res.Errors = append(res.Errors, "v3 content digest: "+err.Error())
			} else {
				res.V3Verified = true
				if len(v3r.Signers) > 0 && len(v3r.Signers[0].Certs) > 0 {
					for _, c := range v3r.Signers[0].Certs {
						res.SignerCerts = append(res.SignerCerts, c.Raw)
					}
				}
			}
		}
	}
	if p := mayFindPair(block, apksigblock.IDV2Signature); p != nil {
		v2r, vErr := v2pkg.Verify(p.Value)
		res.V2 = v2r
		if vErr != nil {
			res.Errors = append(res.Errors, "v2: "+vErr.Error())
		}
		if v2r != nil && v2r.Verified {
			if err := verifyContentDigests(beforeBlock, cd, patchedEOCD, v2r.AlgorithmDigests); err != nil {
				res.Errors = append(res.Errors, "v2 content digest: "+err.Error())
			} else {
				res.V2Verified = true
				if len(res.SignerCerts) == 0 && len(v2r.Signers) > 0 {
					for _, c := range v2r.Signers[0].Certs {
						res.SignerCerts = append(res.SignerCerts, c.Raw)
					}
				}
			}
		}
	}

	res.Verified = res.V31Verified || res.V3Verified || res.V2Verified

	// v1 is checked whether or not there are other signatures.
	if len(cdEntries) > 0 {
		v1r, vErr := v1pkg.Verify(ds, cdEntries)
		if vErr == nil {
			res.V1 = v1r
			res.V1Verified = v1r.Verified
			if !res.Verified && res.V1Verified {
				res.Verified = true
			}
		} else {
			res.Warnings = append(res.Warnings, "v1: "+vErr.Error())
		}
	}

	// minSdk-aware rule: if the APK declares minSdk < 24 in AndroidManifest.xml
	// and the only verified scheme is v2/v3 (which Android < 7.0 cannot read),
	// the APK is effectively unverifiable on the lowest supported platform.
	// apksigner enforces this strictly; we mirror that behaviour.
	if effectiveMin := detectAPKMinSdk(ds, cdEntries); effectiveMin > 0 {
		if effectiveMin < 24 && !res.V1Verified {
			res.Verified = false
			res.Errors = append(res.Errors,
				fmt.Sprintf("APK declares minSdk=%d but has no valid v1 (JAR) signature; required for Android < 7.0",
					effectiveMin))
		}
	}

	return res, nil
}

// detectAPKMinSdk returns the minSdk declared in the APK's AndroidManifest.xml
// or 0 if it could not be determined.
func detectAPKMinSdk(ds datasource.DataSource, entries []zippkg.CDEntry) int {
	for i := range entries {
		if entries[i].Name == "AndroidManifest.xml" {
			data, err := zippkg.ReadEntry(ds, &entries[i])
			if err != nil {
				return 0
			}
			min, err := axml.MinSdk(data)
			if err != nil {
				return 0
			}
			return min
		}
	}
	return 0
}

func mayFindPair(b *apksigblock.Block, id uint32) *apksigblock.Pair {
	if b == nil {
		return nil
	}
	return b.FindPair(id)
}

func patchEOCDCDOffset(eocd []byte, off uint32) {
	if len(eocd) < 22 {
		return
	}
	// CD start offset is at bytes 16..20 (little-endian).
	eocd[16] = byte(off)
	eocd[17] = byte(off >> 8)
	eocd[18] = byte(off >> 16)
	eocd[19] = byte(off >> 24)
}

func verifyContentDigests(
	beforeBlock, cd datasource.DataSource,
	eocd []byte,
	expected map[algo.ContentDigest][]byte,
) error {
	if len(expected) == 0 {
		return errors.New("no claimed digests")
	}
	algos := make([]algo.ContentDigest, 0, len(expected))
	for a := range expected {
		algos = append(algos, a)
	}
	got, err := digest.Compute(algos, beforeBlock, cd, eocd)
	if err != nil {
		return err
	}
	for a, claim := range expected {
		actual, ok := got[a]
		if !ok {
			return fmt.Errorf("missing digest for %v", a)
		}
		if !bytes.Equal(actual, claim) {
			return fmt.Errorf("content digest mismatch for %v: got %x want %x", a, actual, claim)
		}
	}
	return nil
}
