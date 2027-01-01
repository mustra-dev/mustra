package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mustra-dev/mustra/internal/updatesig"
)

// The installer (internal/server/deploy.go) applies the same requirement,
// and TestInstallShKeepsADeveloperIDSignature pins it there: if the two
// drift apart, one of them re-signs a release build ad hoc and discards its
// Developer ID signature.
func TestMacDeveloperIDRequirement(t *testing.T) {
	const want = `=anchor apple generic and identifier "dev.mustra.agent" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists`
	if macDeveloperIDRequirement != want {
		t.Fatalf("macDeveloperIDRequirement = %s, want %s", macDeveloperIDRequirement, want)
	}
}

// TestSignedBuildUpdates runs a code-signed agent build through the update
// download and its manifest check, the way a server offers it: the
// manifest is made from the file as served. tools/signing/selftest.sh sets
// MUSTRA_SIGNED_AGENT after signing; without it there is nothing to test.
func TestSignedBuildUpdates(t *testing.T) {
	path := os.Getenv("MUSTRA_SIGNED_AGENT")
	if path == "" {
		t.Skip("MUSTRA_SIGNED_AGENT is not set (tools/signing/selftest.sh sets it)")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	offer := signedOffer(t, priv, body, "0.90.1", srv.URL)
	if err := offer.Manifest.Verify(priv.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "agent.new")
	if err := downloadVerified(context.Background(), srv.URL, dest, offer.Manifest); err != nil {
		t.Fatalf("the signed build was refused: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("the staged update differs from the signed build")
	}
}

// A deployment whose signing key was replaced: running an install command from
// it again is how an administrator gives the endpoint the new key, and the key
// pinned at enrolment kept winning, so every update was refused for good.
func TestAReinstallBringsTheNewUpdateKey(t *testing.T) {
	newKey := func() ed25519.PublicKey {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	enrolled, reinstalled := newKey(), newKey()
	dir := t.TempDir()
	a := &Agent{cfg: Config{DataDir: filepath.Join(dir, "mustra-agent.db")}, logger: slog.New(slog.DiscardHandler),
		cred: &agentCredential{UpdateSigningKey: updatesig.EncodePublicKey(enrolled)}}
	if got := a.updateKey(); !got.Equal(enrolled) {
		t.Error("without an installer's key the enrolled one is not used")
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, updateKeyFile), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(updatesig.EncodePublicKey(reinstalled) + "\n")
	if got := a.updateKey(); !got.Equal(reinstalled) {
		t.Error("the key of the last install command is not used")
	}
	write("not a key")
	if got := a.updateKey(); !got.Equal(enrolled) {
		t.Error("an unusable file replaced the enrolled key")
	}
}
