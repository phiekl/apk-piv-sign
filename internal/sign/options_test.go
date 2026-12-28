// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"short", []string{"-a", "-s", "9a", "-r", "PIV reader", "-o", "out", "--", "-in.apk"}},
		{"grouped", []string{"-as9a", "-rPIV reader", "-oout", "--", "-in.apk"}},
		{"long", []string{"--align", "--slot=9a", "--reader", "PIV reader", "--output=out", "--", "-in.apk"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := parse(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			if o.in != "-in.apk" || o.out != "out" || !o.align || o.reader != "PIV reader" || o.slot != piv.SlotAuthentication {
				t.Fatalf("unexpected options %+v", o)
			}
		})
	}
}

func TestSignatureOptions(t *testing.T) {
	o := testOptions(t, "--v3.1", "--v4", "--v4-out=detached", "--v3-min-sdk", "29",
		"--v3-max-sdk=34", "--v3.1-min-sdk", "35", "--v3.1-max-sdk=37")
	if o.min3 != 29 || o.max3 != 34 || o.min31 != 35 || o.max31 != 37 || o.idsig != "detached" {
		t.Errorf("unexpected options %+v", o)
	}
}

func TestCommandLine(t *testing.T) {
	for _, tc := range []struct {
		args   string
		status int
		want   string
	}{
		{"-h", 0, "usage: apk-piv-sign"},
		{"--help", 0, "--output"},
		{"-V", 0, "apk-piv-sign "},
		{"--version", 0, "apk-piv-sign "},
		{"", 2, "expected one unsigned APK"},
		{"input", 2, "--output"},
		{"-o output first second", 2, "expected one unsigned APK"},
		{"-o output input --bad", 2, "unknown option --bad"},
		{"-in input -out output", 2, "unknown option"},
		{"-out input", 2, "unknown option"},
		{"-o out input -s --v1", 2, "requires a value"},
		{"--output= input", 2, "requires a value"},
		{"--help=false", 2, "takes no value"},
		{"--version=1", 2, "takes no value"},
		{"-o out --output=other input", 2, "only once"},
		{"--v2=true -o out input", 2, "takes no value"},
		{"--no-v3 -o out input", 2, "--v2"},
		{"--v3-min-sdk=xyz -o out input", 2, "invalid SDK"},
		{"--v3.1 --v3.1-min-sdk=32 -o out input", 2, "v3.1"},
		{"--v4-out signature -o out input", 2, "requires --v4"},
		{"-o out --no-v3 --v1 --v4 input", 2, "requires v2 or v3"},
		{"-o out --no-v3 --v1 -a input", 2, "requires v2 or v3"},
		{"-o out --v4 --v4-out out input", 2, "different output names"},
		{"-o out missing.apk", 1, "read input"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			t.Chdir(t.TempDir())
			var stdout, stderr bytes.Buffer
			status := Run(t.Context(), strings.Fields(tc.args), &stdout, &stderr)
			if status != tc.status {
				t.Fatalf("exit %d, want %d, stderr %q", status, tc.status, stderr.String())
			}
			if status == 0 {
				if stderr.Len() != 0 || !strings.Contains(stdout.String(), tc.want) {
					t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
				}
				return
			}
			msg := stderr.String()
			if stdout.Len() != 0 || !strings.Contains(msg, tc.want) ||
				strings.Count(msg, "error: apk-piv-sign:") != 1 || strings.Contains(msg, "usage:") != (status == 2) {
				t.Errorf("stdout %q, stderr %q", stdout.String(), msg)
			}
		})
	}
}
