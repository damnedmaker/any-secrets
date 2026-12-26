package crypt

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// counting is the bytes 0 to 31.
func counting() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// TestFormatsAreFixed pins what stored data depends on: a changed value here
// means that rows written earlier can no longer be read.
func TestFormatsAreFixed(t *testing.T) {
	m, err := ParseMaster([]byte(" " + base64.StdEncoding.EncodeToString(counting()) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.ID(); got != "131e26235cf6cc6a" {
		t.Errorf("master key id = %s", got)
	}
	aad := valueAAD(Ref{Tenant: "team-a", SecretID: "s1", Key: "password", Version: 3})
	const wantAAD = "00000001310000000576616c7565000000067465616d2d610000000273310000000870617373776f72640000000133"
	if got := hex.EncodeToString(aad); got != wantAAD {
		t.Errorf("associated data = %s", got)
	}
	mac := (&TenantKey{key: counting()}).FileMAC(bytes.Repeat([]byte("k"), 32))
	if got := hex.EncodeToString(mac); got != "801937b67e946b243f734c4917bd6b857d51a12db4d3ab352bf183b879b9f965" {
		t.Errorf("file MAC = %s", got)
	}
}

func TestValueOpensOnlyInItsPlace(t *testing.T) {
	k := NewTenantKey()
	at := Ref{Tenant: "team-a", SecretID: "s1", Key: "password", Version: 3}
	sealed := k.Seal(at, []byte("demo-value"))
	if got, err := k.Open(at, sealed); err != nil || string(got) != "demo-value" {
		t.Fatalf("Open in place = %q, %v", got, err)
	}
	for name, change := range map[string]func(*Ref){
		"tenant":  func(r *Ref) { r.Tenant = "team-b" },
		"secret":  func(r *Ref) { r.SecretID = "s2" },
		"key":     func(r *Ref) { r.Key = "username" },
		"version": func(r *Ref) { r.Version = 4 },
	} {
		other := at
		change(&other)
		if _, err := k.Open(other, sealed); err == nil {
			t.Errorf("Open with another %s succeeded", name)
		}
	}

	m, err := ParseMaster([]byte(base64.StdEncoding.EncodeToString(counting())))
	if err != nil {
		t.Fatal(err)
	}
	otherMaster, err := ParseMaster([]byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("m"), 32))))
	if err != nil {
		t.Fatal(err)
	}
	wrapped := m.Wrap("team-a", k)
	back, err := m.Unwrap("team-a", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := back.Open(at, sealed); err != nil {
		t.Errorf("the unwrapped key does not open the value: %v", err)
	}
	if _, err := m.Unwrap("team-b", wrapped); err == nil {
		t.Error("Unwrap for another tenant succeeded")
	}
	if _, err := otherMaster.Unwrap("team-a", wrapped); err == nil {
		t.Error("Unwrap with another master key succeeded")
	}
}
