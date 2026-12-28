// SPDX-FileCopyrightText: 2026 Agus Ibrahim
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package zip

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"testing"

	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/testutil"
)

func TestFindEOCDOnEmptyArchive(t *testing.T) {
	z := testutil.Zip(t, map[string][]byte{})
	ds := datasource.NewBytes(z)
	eocd, err := FindEOCD(ds)
	if err != nil {
		t.Fatalf("FindEOCD: %v", err)
	}
	if eocd.CDEntries != 0 {
		t.Errorf("entries: got %d, want 0", eocd.CDEntries)
	}
}

func TestFindEOCDWithComment(t *testing.T) {
	// archive/zip doesn't expose comment writer; build manually.
	z := testutil.Zip(t, map[string][]byte{"hello.txt": []byte("hello")})
	// Append a 5-byte comment to the archive's EOCD by patching the comment
	// length and tacking bytes on the end.
	z[len(z)-2] = 0x05
	z[len(z)-1] = 0x00
	z = append(z, []byte("hello")...)
	ds := datasource.NewBytes(z)
	eocd, err := FindEOCD(ds)
	if err != nil {
		t.Fatalf("with comment: %v", err)
	}
	if eocd.CommentLen != 5 {
		t.Errorf("comment len: %d", eocd.CommentLen)
	}
}

// parseCD returns the entries of the ZIP file in ds.
func parseCD(t *testing.T, ds datasource.DataSource) []CDEntry {
	t.Helper()
	eocd, err := FindEOCD(ds)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ParseCD(ds, eocd)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestParseCD_RoundTrip(t *testing.T) {
	z := testutil.Zip(t, map[string][]byte{
		"AndroidManifest.xml": []byte("<manifest/>"),
		"classes.dex":         bytes.Repeat([]byte{0x42}, 4096),
	})
	entries := parseCD(t, datasource.NewBytes(z))
	if len(entries) != 2 {
		t.Fatalf("entries: got %d, want 2", len(entries))
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name] = true
	}
	if !names["AndroidManifest.xml"] || !names["classes.dex"] {
		t.Errorf("missing entries: %v", names)
	}
}

func TestReadEntry_Stored(t *testing.T) {
	// Build a ZIP entry stored uncompressed (CompressionMethod=0).
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: "stored", Method: zip.Store}
	fw, err := w.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("uncompressed payload")
	if _, err := fw.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	ds := datasource.NewBytes(buf.Bytes())
	entries := parseCD(t, ds)
	got, err := ReadEntry(ds, &entries[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("mismatch: %q vs %q", got, want)
	}
}

func TestReadEntry_Deflate(t *testing.T) {
	z := testutil.Zip(t, map[string][]byte{"f.txt": bytes.Repeat([]byte("ab"), 100)})
	ds := datasource.NewBytes(z)
	entries := parseCD(t, ds)
	got, err := ReadEntry(ds, &entries[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := bytes.Repeat([]byte("ab"), 100); !bytes.Equal(got, want) {
		t.Errorf("inflate mismatch: len=%d", len(got))
	}
}

// Sanity: our flate inflater behaves like compress/flate.
func TestInflateMatchesStdlib(t *testing.T) {
	src := []byte("Hello, APK signing!\n")
	var raw bytes.Buffer
	fw, err := flate.NewWriter(&raw, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := inflate(raw.Bytes(), len(src))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, src) {
		t.Errorf("mismatch: %q", got)
	}
}
