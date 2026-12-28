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

## Architecture

```
internal/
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
├── datasource/     # Random access view over the APK bytes
└── buf/            # Length-prefixed slice helpers
```

## Testing

```sh
go test ./...
```

## Compatibility

- Tested on darwin/arm64; no platform-specific code

### Quirks handled

- Certificates with non-standard `PrintableString` characters (`@`, `/`)
  via a lenient parser in `internal/x509util`. The original DER is preserved so
  digests still match the on-disk certificate byte-for-byte.
- `MANIFEST.MF` referencing entries missing from the ZIP — strict reject.
- minSdk-aware verification rules using `internal/axml` to read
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
