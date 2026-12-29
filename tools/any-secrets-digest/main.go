// Command any-secrets-digest prints the SHA-256 of what a SOPS YAML file
// decrypts to, so that scripts/upgrade-test.sh can tell whether two files hold
// the same values without seeing one. It takes the age key from
// SOPS_AGE_KEY_FILE.
package main

import (
	"crypto/sha256"
	"fmt"
	"os"

	"github.com/getsops/sops/v3/aes"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
)

func main() {
	sum, err := digest(os.Args[1:])
	if err != nil {
		// Not the error itself: it may quote the file.
		fmt.Fprintln(os.Stderr, "any-secrets-digest: cannot decrypt the file")
		os.Exit(1)
	}
	fmt.Printf("%x\n", sum)
}

func digest(args []string) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	if len(args) != 1 {
		return none, fmt.Errorf("usage: any-secrets-digest FILE")
	}
	content, err := os.ReadFile(args[0])
	if err != nil {
		return none, err
	}
	store := &yamlstore.Store{}
	tree, err := store.LoadEncryptedFile(content)
	if err != nil {
		return none, err
	}
	key, err := tree.Metadata.GetDataKey()
	if err != nil {
		return none, err
	}
	if _, err := tree.Decrypt(key, aes.NewCipher()); err != nil {
		return none, err
	}
	plain, err := store.EmitPlainFile(tree.Branches)
	if err != nil {
		return none, err
	}
	return sha256.Sum256(plain), nil
}
