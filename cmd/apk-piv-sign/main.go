// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Command apk-piv-sign signs an APK with a YubiKey PIV slot.
//
//go:debug x509negativeserial=1
package main

import (
	"context"
	"os"

	"pxy.se/go/apk-piv-sign/internal/sign"
)

func main() {
	os.Exit(sign.Run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}
