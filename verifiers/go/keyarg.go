// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Roberto Locatelli
//
// A private key on the command line by mistake (0.20.0): the rule and the forms of omega_evidence/_nucleo/arguments.py.
// The same arguments are refused by the four verifiers: tests/test_key_argument_20270101.py compares them.
package oeverify

import (
	"os"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

// KeyAsArgument is what the command says, exit 2, before it reads anything.
const KeyAsArgument = "an argument has the form of a private key (a PEM, 43 or more hexadecimal or base64 digits, a list of 31 " +
	"or more bytes): it is not repeated here, and nothing was read or written; for a file with such a name write ./ before it"

const ws = `\t-\r\x{1c}-\x{20}\x{85}\p{Z}` // white space as Python's str.split has it

// RE2 has no look-around: the character before and after is part of the match, the key is its group
var (
	keyGap   = regexp.MustCompile(`\\+[nrt]|[` + ws + `]`)
	keySpace = regexp.MustCompile(`[` + ws + `]+`)
	keyPEM   = regexp.MustCompile(`(?s)(-----BEGIN.*?(?:-----END[^-]*-----|\z))`)
	keyBytes = regexp.MustCompile(`(?:^|[^0-9A-Za-z])((?:0x)?[0-9A-Fa-f]{1,3}(?:[:,` + ws + `]+(?:0x)?[0-9A-Fa-f]{1,3}){30,})(?:$|[^0-9A-Za-z])`)
	keyHex   = regexp.MustCompile(`(?:^|[` + ws + `=:])([0-9A-Fa-f]+(?:[` + ws + `]+[0-9A-Fa-f]+)+)(?:$|[` + ws + `=])`)
	keyRun   = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/=_.-])([A-Za-z0-9+/=_-]{43,})(?:$|\.$|\.[^A-Za-z0-9+/=_-]|[^A-Za-z0-9+/=_.-])`)
	keyName  = regexp.MustCompile(`^([^` + ws + `=]+)=`)
	keySeed  = regexp.MustCompile(`^S[A-Z2-7]{55}$`)
	key43    = regexp.MustCompile(`[0-9A-Fa-f]{43}`)
	keyDash  = strings.NewReplacer("-", "", "_", "")
	newName  = regexp.MustCompile(`^[\p{L}\p{N}_.+~-]*$`)
	pipeName = regexp.MustCompile(`^[\p{L}\p{N}_.+~\\-]*$`)

	keyWindows = runtime.GOOS == "windows" // a variable, for keyarg_test.go
)

func keyFind(re *regexp.Regexp, s string, ok func(string) bool) bool {
	for {
		m := re.FindStringSubmatchIndex(s)
		if m == nil {
			return false
		}
		if k := s[m[2]:m[3]]; ok(k) && utf8.RuneCountInString(keyGap.ReplaceAllString(k, "")) >= 43 {
			return true
		}
		s = s[m[3]:]
	}
}

func keyForm(run string) bool {
	if strings.ToLower(run) != run && strings.ToUpper(run) != run || keySeed.MatchString(run) {
		return true
	}
	return !strings.Contains(run, "/") && key43.MatchString(keyDash.Replace(run))
}

// keyTexts: what of an argument can be a key; nothing of a path that is there, nor of a new name in a folder that is.
func keyTexts(arg string) (found []string) {
	seps := "/"
	if keyWindows {
		seps = `/\:`
	}
	for n := 0; n < 3; n++ { // -option=NAME=VALUE
		// a named pipe is not looked at, since that takes one of its instances: it is a name in a folder that is there
		if keyWindows && strings.HasPrefix(strings.ToLower(strings.ReplaceAll(arg, "/", `\`)), `\\.\pipe\`) {
			if arg = arg[len(`\\.\pipe\`):]; pipeName.MatchString(arg) {
				return
			}
		} else if _, err := os.Lstat(arg); err == nil {
			return
		} else if i := strings.LastIndexAny(arg, seps) + 1; strings.Trim(arg[:i], "/") != "" {
			if st, err := os.Stat(arg[:i]); err == nil && st.IsDir() {
				if arg = arg[i:]; newName.MatchString(arg) {
					return
				}
			}
		}
		m := keyName.FindStringSubmatch(arg)
		if m == nil {
			break
		}
		found = append(found, m[1])
		arg = arg[len(m[0]):]
	}
	return append(found, arg)
}

// PrivateKeyArgument says whether args have a private key outside the values of the public options.
func PrivateKeyArgument(args []string, public ...string) bool {
	isPublic := func(name string) bool {
		for _, p := range public {
			if p == name {
				return true
			}
		}
		return false
	}
	any := func(string) bool { return true }
	var texts []string
	for i, a := range args {
		if name, _, _ := strings.Cut(a, "="); isPublic(name) || i > 0 && isPublic(args[i-1]) {
			continue
		}
		texts = append(texts, keyTexts(a)...)
	}
	line := strings.Join(texts, " ") // $(cat key.pem) without its quotes is many arguments
	if keyFind(keyPEM, strings.Join(args, " "), any) || keyFind(keyBytes, line, any) ||
		keyFind(keyHex, line, func(k string) bool { return strings.ContainsAny(k, "ABCDEFabcdef") }) {
		return true
	}
	for _, t := range texts {
		if keyFind(keyRun, t, keyForm) {
			return true
		}
		if w := strings.Split(strings.Trim(keySpace.ReplaceAllString(t, " "), " "), " "); len(w) > 1 && utf8.RuneCountInString(w[len(w)-1]) <= utf8.RuneCountInString(w[0]) {
			same := true // a PEM without its BEGIN line
			for _, x := range w[:len(w)-1] {
				same = same && utf8.RuneCountInString(x) == utf8.RuneCountInString(w[0])
			}
			if same && keyFind(keyRun, strings.Join(w, ""), keyForm) {
				return true
			}
		}
	}
	return false
}
