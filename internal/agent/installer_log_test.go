package agent

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/mustra-dev/mustra/internal/deploylog"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Windows Installer writes its logs in UTF-16 with a byte order mark.
func TestInstallerLogInUTF16(t *testing.T) {
	r := deployTestRunner(t)
	text := "=== Verbose logging started: 17.10.2026  09:02:11 ===\r\n" +
		"MSI (s) (A4:10): Produkt: Übung -- Installation erfolgreich.\r\n" + strings.Repeat("ä", 9000)
	raw := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(text)) {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	path := filepath.Join(t.TempDir(), "setup.log")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r.collectLog(proto.DeployPackagePlan{PackageID: "app"}, "install", path)
	if r.err != nil {
		t.Fatal(r.err)
	}
	got := ""
	logs := filepath.Join(filepath.Dir(r.a.cfg.DataDir), "logs")
	if err := deploylog.Walk(t.Context(), logs, r.st.Job.ID, func(ev proto.DeployEvent) error {
		if ev.Stage == "installer_log" {
			got += strings.TrimPrefix(ev.Message, path+"\n")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got != text {
		t.Errorf("log: %.200q (%d bytes), want %.200q (%d bytes)", got, len(got), text, len(text))
	}
}

// A secret in such a log is redacted like in any other.
func TestInstallerLogInUTF16KeepsSecretsOut(t *testing.T) {
	r := deployTestRunner(t)
	r.secrets = []string{"made-up-key-1234"}
	raw := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune("Property(S): PIDKEY = made-up-key-1234\r\n")) {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	path := filepath.Join(t.TempDir(), "setup.log")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r.collectLog(proto.DeployPackagePlan{PackageID: "app"}, "install", path)
	got := ""
	if err := deploylog.Walk(t.Context(), filepath.Join(filepath.Dir(r.a.cfg.DataDir), "logs"), r.st.Job.ID, func(ev proto.DeployEvent) error {
		got += ev.Message
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got = strings.ReplaceAll(got, "\x00", "")
	if strings.Contains(got, "made-up-key") || !strings.Contains(got, "PIDKEY = [redacted]") {
		t.Errorf("log: %q", got)
	}
}
