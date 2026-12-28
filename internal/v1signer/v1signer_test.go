// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package v1signer

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/testutil"
	v1pkg "pxy.se/go/apk-piv-sign/internal/verifier/v1"
	zippkg "pxy.se/go/apk-piv-sign/internal/zip"
)

func makeTestAPK(t *testing.T) []byte {
	t.Helper()
	return testutil.Zip(t, map[string][]byte{
		"AndroidManifest.xml":    []byte("<manifest/>"),
		"classes.dex":            bytes.Repeat([]byte{0x42}, 4096),
		"res/values/strings.xml": []byte("<resources><string name=\"app_name\">Test</string></resources>"),
	})
}

// signTestAPK signs a test APK with v1 and calls change on its files, by name,
// before it writes them.
func signTestAPK(t *testing.T, priv crypto.Signer, cert *x509.Certificate, change func(files map[string][]byte)) []byte {
	t.Helper()
	apkBytes := makeTestAPK(t)
	ds := datasource.NewBytes(apkBytes)
	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := zippkg.ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Sign(ds, entries, &SignerConfig{PrivateKey: priv, Cert: cert})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	files := map[string][]byte{
		"META-INF/MANIFEST.MF":          out.Manifest,
		"META-INF/CERT.SF":              out.SF,
		"META-INF/CERT" + out.Extension: out.PKCS7,
	}
	for i := range entries {
		data, err := zippkg.ReadEntry(ds, &entries[i])
		if err != nil {
			t.Fatal(err)
		}
		files[entries[i].Name] = data
	}
	change(files)

	var signed bytes.Buffer
	w := zip.NewWriter(&signed)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return signed.Bytes()
}

func verifyV1(t *testing.T, apk []byte) *v1pkg.Result {
	t.Helper()
	ds := datasource.NewBytes(apk)
	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := zippkg.ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}
	res, err := v1pkg.Verify(ds, entries)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return res
}

func testV1RoundTrip(t *testing.T, priv crypto.Signer, cert *x509.Certificate) {
	t.Helper()
	res := verifyV1(t, signTestAPK(t, priv, cert, func(map[string][]byte) {}))
	if !res.Verified {
		t.Errorf("v1 not verified: %+v", res)
	}
}

func TestV1ChangedAPK(t *testing.T) {
	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "v1-test")
	for _, tc := range []struct {
		name   string
		change func(files map[string][]byte)
	}{
		{"added file", func(f map[string][]byte) { f["classes2.dex"] = []byte("added") }},
		{"changed file", func(f map[string][]byte) { f["classes.dex"] = []byte("changed") }},
		{"removed file", func(f map[string][]byte) { delete(f, "classes.dex") }},
		{"added file with a manifest section", func(f map[string][]byte) {
			f["classes2.dex"] = []byte("added")
			sum := sha256.Sum256(f["classes2.dex"])
			f["META-INF/MANIFEST.MF"] = fmt.Appendf(f["META-INF/MANIFEST.MF"],
				"Name: classes2.dex\r\nSHA-256-Digest: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		}},
		{"changed signature file", func(f map[string][]byte) {
			f["META-INF/CERT.SF"] = append(f["META-INF/CERT.SF"], "\r\n"...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if res := verifyV1(t, signTestAPK(t, key, cert, tc.change)); res.Verified {
				t.Errorf("accepted the APK: %+v", res)
			}
		})
	}
}

func TestV1SignRSA(t *testing.T) {
	key := testutil.RSAKey(t)
	testV1RoundTrip(t, key, testutil.Cert(t, key, "v1-test"))
}

func TestV1SignECDSA(t *testing.T) {
	key := testutil.ECKey(t)
	testV1RoundTrip(t, key, testutil.Cert(t, key, "v1-test"))
}

func TestV1ManifestFormat(t *testing.T) {
	apkBytes := makeTestAPK(t)
	ds := datasource.NewBytes(apkBytes)
	eocd, err := zippkg.FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := zippkg.ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}

	key := testutil.RSAKey(t)
	cert := testutil.Cert(t, key, "v1-test")

	out, err := Sign(ds, entries, &SignerConfig{PrivateKey: key, Cert: cert})
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(out.Manifest, []byte("Manifest-Version: 1.0\r\n")) {
		t.Error("manifest missing version header")
	}
	if !bytes.Contains(out.Manifest, []byte("SHA-256-Digest: ")) {
		t.Error("manifest missing digest entries")
	}
	if !bytes.Contains(out.SF, []byte("SHA-256-Digest-Manifest: ")) {
		t.Error("SF missing whole-manifest digest")
	}
	if out.Extension != ".RSA" {
		t.Errorf("expected .RSA extension, got %s", out.Extension)
	}
}
