// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

package sign

import "runtime/debug"

// version is set by make from git describe.
var version string

// resolveVersion returns the version that make has set, or else the one that
// Go has recorded for the module, as go install does.
func resolveVersion(set string, info *debug.BuildInfo, ok bool) string {
	if set != "" {
		return set
	}
	if ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "unknown"
}
