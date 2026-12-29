// Command any-secrets-same tells scripts/upgrade-test.sh whether two SOPS files
// hold the same values, by its exit code alone: 0 same, 1 others, 2 no answer.
package main

import (
	"fmt"
	"os"

	"github.com/szymonrychu/any-secrets/internal/sopsfile"
)

func main() {
	same, err := compare(os.Args[1:])
	switch {
	case err != nil:
		// The errors of sopsfile are fixed codes and file names: no content.
		fmt.Fprintln(os.Stderr, "any-secrets-same:", err)
		os.Exit(2)
	case !same:
		os.Exit(1)
	}
}

func compare(args []string) (bool, error) {
	if len(args) != 4 {
		return false, fmt.Errorf("usage: any-secrets-same AGE_KEY_FILE PGP_PUBLIC_KEY_FILE FILE FILE")
	}
	var raw [4][]byte
	for i, name := range args {
		content, err := os.ReadFile(name)
		if err != nil {
			return false, err
		}
		raw[i] = content
	}
	id, err := sopsfile.ParseAge(string(raw[0]))
	if err != nil {
		return false, err
	}
	pgp, err := sopsfile.ParsePGP(string(raw[1]))
	if err != nil {
		return false, err
	}
	var files [2]*sopsfile.File
	for i, content := range raw[2:] {
		f, err := sopsfile.Load(content, sopsfile.Keys{Identity: id, PGP: []sopsfile.PGPKey{pgp}})
		if err != nil {
			return false, err
		}
		if err := f.Decrypt(); err != nil {
			return false, err
		}
		files[i] = f
	}
	return files[0].SameContent(files[1]), nil
}
