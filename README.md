<!--
SPDX-FileCopyrightText: 2026 Agus Ibrahim

SPDX-License-Identifier: Apache-2.0
-->

# apksig-go

## What it does

| Scheme | Verify | Sign |
|---|:---:|:---:|
| **v1** (JAR signing)            | ✅ | ✅ |
| **v2** (APK Signature Scheme v2) | ✅ | ✅ |
| **v3** (APK Signature Scheme v3) | ✅ | ✅ |
| **v3.1** (key rotation, SDK ≥ 33) | ✅ | ✅ |
| **v4** (`.idsig`, fs-verity)     | ✅ | ✅ |
| **v4.1** (dual-signer `.idsig`)   | ✅ | ✅ |
| **SigningCertificateLineage**    | ✅ | – |
| **zipalign** (4-byte entry alignment) | ✅ | ✅ |

Verified APKs signed by this library are accepted byte-for-byte by Google's
upstream `apksigner` reference tool. Verification has been cross-validated
against `apksigner` on 100+ real APKs (`tests/e2e`).

## Quick start

### Library usage

```go
package main

import (
    "fmt"
    "os"

    "github.com/agusibrahim/apksig-go/pkg/apkverifier"
    "github.com/agusibrahim/apksig-go/pkg/datasource"
)

func main() {
    f, _ := os.Open("app.apk")
    defer f.Close()
    st, _ := f.Stat()
    ds := datasource.NewReaderAt(f, st.Size())
    res, _ := apkverifier.Verify(ds, 24, 35)
    fmt.Printf("verified=%v v1=%v v2=%v v3=%v\n",
        res.Verified, res.V1Verified, res.V2Verified, res.V3Verified)
}
```

## Architecture

```
pkg/
├── apkverifier/    # Orchestrator: tries v3.1 → v3 → v2 → v1
├── verifier/{v1,v2,v3,v4}/
├── apkwriter/      # Streams a re-signed APK
├── signer/         # Builds v2/v3/v3.1 signing block payloads
├── v1signer/       # Builds META-INF (MANIFEST.MF / *.SF / *.RSA) for v1
├── v4signer/       # Builds .idsig files
├── apksigblock/    # APK Signing Block parser
├── digest/         # Chunked SHA-256/512 + verity Merkle tree
├── algo/           # Signature algorithm table (RSA-PKCS1, RSA-PSS, ECDSA, DSA)
├── pkcs7/          # PKCS#7 SignedData (DER) for v1
├── jarmanifest/    # MANIFEST.MF / .SF parser
├── lineage/        # SigningCertificateLineage (proof-of-rotation)
├── x509util/       # Lenient X.509 parser (handles Huawei/legacy quirks)
├── axml/           # Binary AndroidManifest.xml parser (extract minSdkVersion)
├── zip/            # ZIP / EOCD / CD parsing + zipalign helpers
├── datasource/     # io.ReaderAt-based view abstraction (WASM-safe)
└── buf/            # Length-prefixed slice helpers

testdata/apk/       # Real APK fixtures for end-to-end tests
tests/e2e/          # Integration tests including apksigner cross-check
```

## Testing

```sh
go test ./...
```

The `tests/e2e/TestCrossValidate_Apksigner` test compares this port's output
against Google's reference `apksigner` if it is on `PATH` (skipped otherwise).

## Compatibility

- Tested on darwin/arm64; no platform-specific code

### Quirks handled

- Certificates with non-standard `PrintableString` characters (`@`, `/`)
  via a lenient parser in `pkg/x509util`. The original DER is preserved so
  digests still match the on-disk certificate byte-for-byte.
- `MANIFEST.MF` referencing entries missing from the ZIP — strict reject.
- minSdk-aware verification rules using `pkg/axml` to read
  `minSdkVersion` from the binary `AndroidManifest.xml`.

### Intentionally not implemented

- v1 (JAR) signing for non-standard manifest entries with continuation
  lines beyond what `keytool` produces — the writer matches `apksigner`
  output for typical Gradle builds.
- Source stamp signing/verification.

## License

Apache-2.0. See [LICENSE](LICENSE).

This is a clean-room port, but the design closely follows the upstream apksig
algorithms and constants. The original Java apksig source code is also
Apache-2.0 licensed (Copyright The Android Open Source Project).
