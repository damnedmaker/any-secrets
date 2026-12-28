// Command any-secrets-demo is for the quickstart only, never for a deployment: it
// makes test keys, runs a throwaway login issuer beside any-secrets on loopback
// and calls one MCP tool.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	issuerAddr = "127.0.0.1:7896"
	serverAddr = "127.0.0.1:7895"
	linksAddr  = "127.0.0.1:7894"
)

const usage = "usage: any-secrets-demo init DIR | serve DIR | call DIR TOOL JSON [FILE]"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch a := os.Args[1:]; {
	case len(a) == 2 && a[0] == "init":
		err = initDir(a[1])
	case len(a) == 2 && a[0] == "serve":
		err = serve(ctx, a[1])
	case (len(a) == 4 || len(a) == 5) && a[0] == "call":
		file := ""
		if len(a) == 5 {
			file = a[4]
		}
		err = call(ctx, a[1], a[2], a[3], file)
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// initDir makes a new DIR with test keys, an empty dict and a config. It prints
// no key.
func initDir(dir string) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	keys := filepath.Join(dir, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		return err
	}
	master := make([]byte, 32)
	_, _ = rand.Read(master) // never fails: it ends the process instead
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	// The second recipient every file needs. Its private half is thrown away.
	pgp, err := openpgp.NewEntity("demo", "", "demo@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		return err
	}
	var public bytes.Buffer
	w, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := errors.Join(pgp.Serialize(w), w.Close()); err != nil {
		return err
	}
	// JSON is YAML too.
	config, err := json.MarshalIndent(map[string]any{
		"database": map[string]any{"url": "file:" + filepath.Join(dir, "any-secrets.db")},
		"auth":     map[string]any{"oidc": map[string]any{"issuer": "http://" + issuerAddr, "audience": "any-secrets"}},
		"server": map[string]any{"listen": serverAddr, "public_url": "https://secrets.example.test",
			"links_listen": linksAddr, "links_url": "https://links.example.test"},
		"sops": map[string]any{"pgp_public_keys": []string{public.String()}},
		"tenancy": map[string]any{"tenants": []map[string]any{
			{"name": "team-a", "groups": []string{"any-secrets-team-a"}, "age_recipient": id.Recipient().String()},
		}},
		"keys": map[string]any{"dir": keys},
		"dict": map[string]any{"file": filepath.Join(dir, "tenants.yaml"), "every": "1s"},
	}, "", "  ")
	if err != nil {
		return err
	}
	for name, content := range map[string]string{
		"keys/master.key":     base64.StdEncoding.EncodeToString(master),
		"keys/age-team-a.key": id.String(),
		"tenants.yaml":        "tenants: {}\n",
		"config.yaml":         string(config),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			return err
		}
	}
	fmt.Println("test keys and config written to", filepath.Base(dir))
	return nil
}

// serve runs the test issuer, writes a one hour token of team-a to DIR/token and
// runs the any-secrets binary that lies beside this one until ctx ends.
func serve(ctx context.Context, dir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", issuerAddr)
	if err != nil {
		return err
	}
	issuer := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "demo", Algorithm: oidc.RS256}}}
	issuer.SetIssuer("http://" + issuerAddr)
	srv := &http.Server{Handler: issuer, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	claims := fmt.Sprintf(`{"iss":"http://%s","aud":"any-secrets","sub":"demo","preferred_username":"demo","typ":"Bearer","groups":["any-secrets-team-a"],"exp":%d}`,
		issuerAddr, time.Now().Add(time.Hour).Unix())
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(oidctest.SignIDToken(key, "demo", oidc.RS256, claims)), 0o600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(self), "any-secrets"), "serve", "--config", filepath.Join(dir, "config.yaml"))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	// No setting from outside may move the server off loopback or to a real database.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "ANY_SECRETS_") })
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if err := cmd.Run(); ctx.Err() == nil {
		return err
	}
	return nil
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// call runs one tool as an agent would. A returned file goes to file, any other
// answer to stdout.
func call(ctx context.Context, dir, tool, args, file string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Waits for a server that is still starting.
	for {
		res, err := http.Get("http://" + serverAddr + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no server ready on %s, see %s", serverAddr, filepath.Join(dir, "server.log"))
		case <-time.After(100 * time.Millisecond):
		}
	}
	token, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil {
		return err
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "any-secrets-demo", Version: "0"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: "http://" + serverAddr + "/mcp", HTTPClient: &http.Client{Transport: bearer(token)}, DisableStandaloneSSE: true}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: json.RawMessage(args)})
	if err != nil {
		return err
	}
	var text strings.Builder
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text.WriteString(t.Text)
		}
	}
	if res.IsError {
		return errors.New(text.String())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text.String()), &out); err != nil {
		return err
	}
	if file != "" {
		content, ok := out["content"].(string)
		if !ok {
			return fmt.Errorf("the answer of %s has no content, %s not written", tool, file)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			return err
		}
		fmt.Println("encrypted file written to", file)
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
