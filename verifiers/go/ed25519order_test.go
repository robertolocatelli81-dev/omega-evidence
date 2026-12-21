// SPDX-License-Identifier: Apache-2.0
package oeverify

import (
	"crypto/ed25519"
	"sync"
	"testing"
)

// 0.17.0: VerifyPack may be called from several goroutines, so the Ed25519 check keeps nothing between calls. With a
// map of answers written inside weakEd25519 this test ended the process ("fatal error: concurrent map writes") or,
// under -race, reported the race.
func TestWeakEd25519FromSeveralGoroutines(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pk, sk, err := ed25519.GenerateKey(nil)
			if err != nil || weakEd25519(pk, ed25519.Sign(sk, []byte("m"))) {
				t.Error("an honest key and its signature are refused")
			}
		}()
	}
	wg.Wait()
	if !weakEd25519(make([]byte, 32), make([]byte, 64)) { // y = 0: a point of order 4
		t.Error("a key of small order is not refused")
	}
}
