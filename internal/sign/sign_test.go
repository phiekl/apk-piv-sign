// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"

	"pxy.se/go/apk-piv-sign/internal/apkverifier"
	"pxy.se/go/apk-piv-sign/internal/datasource"
	"pxy.se/go/apk-piv-sign/internal/testutil"
	v4 "pxy.se/go/apk-piv-sign/internal/verifier/v4"
)

// testCard exposes only the certificate and signing operations to the caller.
type testCard struct {
	key     crypto.Signer
	cert    *x509.Certificate
	slot    piv.Slot
	calls   int
	failAt  int
	failErr error // The default is errTouch.

	old      bool // The firmware can't report the policies.
	pins     piv.PINPolicy
	touch    piv.TouchPolicy
	pinErr   error
	verified int
	auth     piv.KeyAuth
}

const testPIN = "123456"

// quiet enters the PIN and shows nothing.
var quiet = console{io.Discard, func(string) (string, error) { return testPIN, nil }}

func (c *testCard) Version() piv.Version {
	if c.old {
		return piv.Version{Major: 5, Minor: 2}
	}
	return piv.Version{Major: 5, Minor: 7}
}

func (c *testCard) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	if slot != c.slot || c.old {
		return piv.KeyInfo{}, errors.New("no key information")
	}
	return piv.KeyInfo{PINPolicy: c.pins, TouchPolicy: c.touch}, nil
}

func (c *testCard) VerifyPIN(pin string) error {
	c.verified++
	if c.pinErr == nil && pin != testPIN {
		return errors.New("unexpected PIN")
	}
	return c.pinErr
}

func (c *testCard) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if slot != c.slot || c.cert == nil {
		return nil, piv.ErrNotFound
	}
	return c.cert, nil
}

func (c *testCard) PrivateKey(slot piv.Slot, pub crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	if slot != c.slot || pub != c.cert.PublicKey || auth.PINPrompt == nil || auth.PIN != "" {
		return nil, errors.New("wrong slot, public key or PIN source")
	}
	c.auth = auth
	return c, nil
}

func (c *testCard) Public() crypto.PublicKey { return c.cert.PublicKey }

var errTouch = errors.New("touch timed out")

func (c *testCard) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// piv-go asks before each signature with this policy.
	if c.auth.PINPolicy == piv.PINPolicyAlways {
		if pin, err := c.auth.PINPrompt(); err != nil || pin != testPIN {
			return nil, fmt.Errorf("got PIN %q, error %v", pin, err)
		}
	}
	c.calls++
	if c.calls == c.failAt {
		if c.failErr != nil {
			return nil, c.failErr
		}
		return nil, errTouch
	}
	return c.key.Sign(r, digest, opts)
}

func newCard(t *testing.T, useEC bool) *testCard {
	t.Helper()
	return cardWithKey(t, useEC, 2048)
}

func cardWithKey(t *testing.T, useEC bool, bits int) *testCard {
	t.Helper()
	var key crypto.Signer
	var err error
	if useEC {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, bits)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &testCard{key: key, cert: testutil.Cert(t, key, "test"), slot: piv.SlotSignature, pins: piv.PINPolicyAlways, touch: piv.TouchPolicyAlways}
}

func unsigned(t *testing.T) []byte {
	t.Helper()
	return testutil.Zip(t, map[string][]byte{
		"AndroidManifest.xml":  []byte("test"),
		"classes.dex":          []byte("test"),
		"META-INF/app.version": []byte("test"),
	})
}

func testOptions(t *testing.T, flags ...string) options {
	t.Helper()
	dir := t.TempDir()
	args := []string{"-o", filepath.Join(dir, "signed.apk"), filepath.Join(dir, "in.apk")}
	o, err := parse(append(args, flags...))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestSign(t *testing.T) {
	src := datasource.NewBytes(unsigned(t))
	if err := validateAPK(src); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags []string
		ec    bool
		calls int
	}{
		{"default", nil, false, 1},
		{"ecdsa", []string{"-s", "9A"}, true, 1},
		{"v1", []string{"--v1", "--no-v3"}, false, 1},
		{"v2", []string{"--v2", "--no-v3"}, true, 1},
		{"v4", []string{"--v4"}, false, 2},
		{"all", []string{"--v1", "--v2", "--v3.1", "--v4", "--align"}, true, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := testOptions(t, tc.flags...)
			c := newCard(t, tc.ec)
			if tc.name == "ecdsa" {
				c.slot = piv.SlotAuthentication
			}
			apk, side, err := signAPK(src, o, c, quiet)
			if err != nil {
				t.Fatal(err)
			}
			if c.calls != tc.calls {
				t.Fatalf("got %d signatures, want %d", c.calls, tc.calls)
			}
			r, err := apkverifier.Verify(datasource.NewBytes(apk))
			if err != nil {
				t.Fatal(err)
			}
			if r.V1Verified != o.v1 || r.V2Verified != o.v2 || r.V3Verified != o.v3 || r.V31Verified != o.v31 || (side != nil) != o.v4 {
				t.Fatalf("wrong signatures: v1 %t v2 %t v3 %t v3.1 %t v4 %t errors %v", r.V1Verified, r.V2Verified, r.V3Verified, r.V31Verified, side != nil, r.Errors)
			}
			if o.v3 && (len(r.SignerCerts) != 1 || !bytes.Equal(c.cert.Raw, r.SignerCerts[0])) {
				t.Fatal("wrong signing certificate")
			}
			if o.v4 {
				v, err := v4.Verify(side, datasource.NewBytes(apk))
				if err != nil || !v.Verified || (o.v31 && (len(v.ExtraBlocks) != 1 || !v.ExtraBlocks[0].Verified)) {
					t.Fatalf("v4 verification: %v, %v", v, err)
				}
			}
			if err := save(t.Context(), o, apk, side); err != nil {
				t.Fatal(err)
			}
			if err := save(t.Context(), o, apk, side); !errors.Is(err, os.ErrExist) {
				t.Fatalf("overwrite returned %v", err)
			}
		})
	}
}

func TestCardErrors(t *testing.T) {
	src := datasource.NewBytes(unsigned(t))
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *testCard)
		want  error
	}{
		{"no certificate", func(t *testing.T, c *testCard) { c.cert = nil }, piv.ErrNotFound},
		{"wrong certificate", func(t *testing.T, c *testCard) { c.cert = newCard(t, true).cert }, nil},
		{"declined second signature", func(t *testing.T, c *testCard) { c.failAt = 2 }, errTouch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCard(t, true)
			tc.setup(t, c)
			o := testOptions(t, "--v4")
			apk, side, err := signAPK(src, o, c, quiet)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || apk != nil || side != nil {
				t.Fatalf("signing returned %d and %d bytes, error %v", len(apk), len(side), err)
			}
		})
	}
}

func TestArguments(t *testing.T) {
	for _, flag := range []string{"--key", "--cert", "--keystore", "--alias", "--keypass", "--storepass", "--pin", "--slot", "--v4-out"} {
		t.Run(flag, func(t *testing.T) {
			_, err := parse([]string{"a", "-o", "b", flag, "file:ignored"})
			if err == nil {
				t.Fatal("accepted invalid option")
			}
		})
	}
	for _, s := range []string{"82", "95", "9a", "9c", "9d", "9e"} {
		slot, err := parseSlot(s)
		if err != nil || slot.String() != s {
			t.Errorf("slot %s: got %s, %v", s, slot, err)
		}
	}
	for _, s := range []string{"81", "96", "9b", "f9", ""} {
		if _, err := parseSlot(s); err == nil {
			t.Errorf("accepted slot %q", s)
		}
	}
}

func TestSelectReader(t *testing.T) {
	for _, tc := range []struct {
		name            string
		readers         []string
		requested, want string
	}{
		{"none", nil, "", ""},
		{"single", []string{"a"}, "", "a"},
		{"missing", []string{"a"}, "b", ""},
		{"ambiguous", []string{"a", "b"}, "", ""},
		{"exact", []string{"a", "b"}, "b", "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectReader(tc.readers, tc.requested)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

// apksigner returns the path of Android's tool and skips the test without it.
// It fails instead when TEST_UNSIGNED_APK asks for a test that needs the tool.
func apksigner(t *testing.T) string {
	t.Helper()
	tool, err := exec.LookPath("apksigner")
	if errors.Is(err, exec.ErrNotFound) && os.Getenv("TEST_UNSIGNED_APK") == "" {
		t.Skip("apksigner is unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	return tool
}

func TestAndroidVerifier(t *testing.T) {
	tool := apksigner(t)
	data := unsigned(t)
	if name := os.Getenv("TEST_UNSIGNED_APK"); name != "" {
		var err error
		data, err = os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
	}
	src := datasource.NewBytes(data)
	if err := validateAPK(src); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, flags string
		ec          bool
		bits        int
	}{
		{"RSA-4096", "", false, 4096},
		{"legacy", "--v2 --v1", false, 2048},
		{"ECDSA", "--v4", true, 0},
		{"v4.1", "--v3.1 --v4", false, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := testOptions(t, strings.Fields(tc.flags)...)
			apk, side, err := signAPK(src, o, cardWithKey(t, tc.ec, tc.bits), quiet)
			if err != nil {
				t.Fatal(err)
			}
			if err := save(t.Context(), o, apk, side); err != nil {
				t.Fatal(err)
			}
			minSDK := "28"
			if o.v1 {
				minSDK = "23"
			}
			args := []string{"verify", "--verbose", "--min-sdk-version", minSDK}
			if o.v4 {
				args = append(args, "--v4-signature-file", o.idsig)
			}
			out, err := exec.CommandContext(t.Context(), tool, append(args, o.out)...).CombinedOutput()
			if err != nil {
				t.Fatalf("apksigner: %v\n%s", err, out)
			}
			for scheme, enabled := range map[string]bool{"v1": o.v1, "v2": o.v2, "v3": o.v3, "v3.1": o.v31, "v4": o.v4} {
				if !enabled {
					continue
				}
				found := false
				for line := range strings.Lines(string(out)) {
					if strings.HasPrefix(line, "Verified using "+scheme+" scheme ") && strings.HasSuffix(strings.TrimSpace(line), ": true") {
						found = true
					}
				}
				if !found {
					t.Errorf("apksigner did not verify %s:\n%s", scheme, out)
				}
			}
		})
	}
}

// The verifier has to accept what Android's signer makes.
func TestAndroidSigner(t *testing.T) {
	tool := apksigner(t)
	for _, tc := range []struct {
		name           string
		ec             bool
		bits           int
		v2, v3, verity bool
	}{
		{"v2", false, 2048, true, false, false},
		{"v2 with verity", false, 2048, true, false, true},
		{"v3", true, 0, false, true, false},
		{"v3 with verity", true, 0, false, true, true},
		{"SHA-512 with verity", false, 4096, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cardWithKey(t, tc.ec, tc.bits)
			key, err := x509.MarshalPKCS8PrivateKey(c.key)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			for name, data := range map[string][]byte{"key": key, "cert": c.cert.Raw, "in.apk": unsigned(t)} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), tool, "sign", "--key", "key", "--cert", "cert",
				"--min-sdk-version", "28", "--v1-signing-enabled", "false",
				"--v2-signing-enabled", strconv.FormatBool(tc.v2),
				"--v3-signing-enabled", strconv.FormatBool(tc.v3),
				"--v4-signing-enabled", "true", "--verity-enabled", strconv.FormatBool(tc.verity),
				"--out", "out.apk", "in.apk")
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("apksigner: %v\n%s", err, out)
			}
			apk, err := os.ReadFile(filepath.Join(dir, "out.apk"))
			if err != nil {
				t.Fatal(err)
			}
			side, err := os.ReadFile(filepath.Join(dir, "out.apk.idsig"))
			if err != nil {
				t.Fatal(err)
			}
			src := datasource.NewBytes(apk)
			r, err := apkverifier.Verify(src)
			if err != nil || r.V2Verified != tc.v2 || r.V3Verified != tc.v3 {
				t.Errorf("v2 %t v3 %t errors %v, %v", r.V2Verified, r.V3Verified, r.Errors, err)
			}
			if v, err := v4.Verify(side, src); err != nil || !v.Verified {
				t.Errorf("v4: verified %t, error %v", v.Verified, err)
			}
		})
	}
}

// A v1 signature adds three files, and the file count has 16 bits.
func TestV1FileLimit(t *testing.T) {
	files := map[string][]byte{"AndroidManifest.xml": []byte("test")}
	for i := range maxZIPFiles - 4 {
		files[strconv.Itoa(i)] = nil
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{{"most files", true}, {"one more", false}} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.ok {
				files["another"] = nil
			}
			c := newCard(t, true)
			apk, _, err := signAPK(datasource.NewBytes(testutil.Zip(t, files)), testOptions(t, "--v1", "--v2"), c, quiet)
			if !tc.ok {
				if err == nil || !strings.Contains(err.Error(), "at most 65531") || c.calls != 0 {
					t.Fatalf("%d signatures, error %v", c.calls, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := apkverifier.Verify(datasource.NewBytes(apk))
			if err != nil || !r.V1Verified || !r.V2Verified {
				t.Fatalf("result %+v, error %v", r, err)
			}
		})
	}
}

func TestInvalidInput(t *testing.T) {
	o := testOptions(t)
	for _, data := range [][]byte{[]byte("not an APK"), unsigned(t)[:40]} {
		if err := os.WriteFile(o.in, data, 0600); err != nil {
			t.Fatal(err)
		}
		err := signFile(t.Context(), o, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "read APK") {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(o.out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected output: %v", err)
		}
	}
}

func TestOutputCollision(t *testing.T) {
	o := testOptions(t, "--v4")
	o.out = o.in
	input := unsigned(t)
	if err := os.WriteFile(o.in, input, 0600); err != nil {
		t.Fatal(err)
	}
	if err := save(t.Context(), o, []byte("new"), []byte("sidecar")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("got %v", err)
	}
	got, err := os.ReadFile(o.in)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("original APK changed: %v", err)
	}
	if _, err := os.Stat(o.idsig); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sidecar left behind: %v", err)
	}
}

func TestPINRejectsRedirection(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := f.WriteString("example\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	pin, err := readPIN(t.Context(), int(f.Fd()), "PIN: ")
	if pin != "" || err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("expected a terminal error, got %v", err)
	}
}
