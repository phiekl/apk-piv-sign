// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	info := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Main: debug.Module{Version: version}}
	}
	for _, tc := range []struct {
		name string
		set  string
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		{"set by make", "v0.1.0-4-gabcdef0", info("v0.1.0"), true, "v0.1.0-4-gabcdef0"},
		{"recorded by Go", "", info("v0.1.0"), true, "v0.1.0"},
		{"built without Git", "", info("(devel)"), true, "unknown"},
		{"no version recorded", "", info(""), true, "unknown"},
		{"nothing recorded", "", nil, false, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.set, tc.info, tc.ok); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
