package main

import (
	"crypto/ecdh"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireguardKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backbone.key")
	pub, err := wireguardKey(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, %v", info.Mode().Perm(), err)
	}
	data, _ := os.ReadFile(path)
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != pub {
		t.Fatal("public key does not match the stored private key")
	}
	again, err := wireguardKey(path)
	if err != nil || again != pub {
		t.Fatalf("existing key not reused: %v %v", again, err)
	}
	bad := filepath.Join(t.TempDir(), "bad.key")
	_ = os.WriteFile(bad, []byte("not a key\n"), 0o600)
	if _, err := wireguardKey(bad); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestCollectWithoutBird(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no birdc
	c := &collector{}
	c.sample()
	obs := c.collect()
	if obs.BirdOK || obs.Demo || len(obs.Protocols) != 0 {
		t.Fatalf("missing birdc reported as healthy: %+v", obs)
	}
	c.demo = true
	obs = c.collect()
	if !obs.BirdOK || !obs.Demo || obs.BGPExpected == 0 {
		t.Fatalf("demo sample not marked: %+v", obs)
	}
}
