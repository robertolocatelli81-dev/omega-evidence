// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
package oeverify

import (
	"strings"
	"testing"
)

// A key after the name of a Windows named pipe is found, and the name alone is none; read as on Windows, on every system.
func TestPrivateKeyAfterAWindowsPipe(t *testing.T) {
	defer func(was bool) { keyWindows = was }(keyWindows)
	keyWindows = true
	pipe, key := `\\.\pipe\`, strings.Repeat("f", 64)
	for arg, want := range map[string]bool{
		pipe + "Ledger": false, "//./PIPE/Ledger": false, pipe + `Ledger\a.b-` + key: false, "-ledger=" + pipe + "Ledger-" + key: false,
		pipe + "Ledger " + key: true, pipe + " " + key: true, pipe + "Ledger," + key: true, "-ledger=" + pipe + "x " + key: true,
	} {
		if got := PrivateKeyArgument([]string{arg}); got != want {
			t.Errorf("%q: %v, want %v", arg, got, want)
		}
	}
}
