package cli_test

import (
	"fmt"
	"os"
	"testing"

	"github.com/damnedmaker/any-secrets/internal/cli"
)

func TestMain(m *testing.M) {
	// self-update tests run this binary as the new release.
	switch os.Getenv(cli.ChildEnv) {
	case "":
	case "fail":
		os.Exit(3)
	default:
		fmt.Println("child", os.Args[1:])
		os.Exit(0)
	}
	os.Exit(m.Run())
}
