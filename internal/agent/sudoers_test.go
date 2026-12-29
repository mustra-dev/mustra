//go:build linux || freebsd

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The expectations are what sudo -l answers for the same files.
func TestSudoersGrants(t *testing.T) {
	base := filepath.Join(t.TempDir(), "sudoers")
	if err := os.Mkdir(base+".d", 0o755); err != nil {
		t.Fatal(err)
	}
	for path, text := range map[string]string{
		base: "# comment\nDefaults env_reset\nroot\tALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\nCmnd_Alias WEB = /bin/systemctl\n" +
			"User_Alias OPS = alice, \\\n    bob : DBA = carol\nLOOP ALL=ALL\nUser_Alias LOOP = LOOP\n@includedir /etc/sudoers.d\n",
		base + ".d/ops":     "OPS ALL=(ALL) ALL\nerin , DBA ALL = WEB\n",
		base + ".d/domain":  "%domain\\ admins ALL=(ALL) ALL\n\"%CORP\\\\it staff\" ALL=(ALL) ALL\n%:nonunix ALL=ALL\n#1000 ALL=ALL\n",
		base + ".d/ops.bak": "dave ALL=(ALL) ALL\n",
		base + ".d/ops~":    "dave ALL=(ALL) ALL\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, g := range sudoersGrants(base) {
		got = append(got, g.kind+" "+g.name+" "+g.via)
	}
	slices.Sort(got)
	want := []string{
		"group CORP\\it staff sudoers.d/domain", "group domain admins sudoers.d/domain", "group nonunix sudoers.d/domain", "group sudo sudoers",
		"user alice sudoers.d/ops", "user bob sudoers.d/ops", "user carol sudoers.d/ops", "user erin sudoers.d/ops", "user root sudoers",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func FuzzSudoersList(f *testing.F) {
	f.Add(`a, "b c" , d\ e ALL=(ALL) ALL`)
	f.Add("%:x : B = \\")
	f.Fuzz(func(t *testing.T, s string) {
		if _, rest := sudoersList(s); len(rest) > len(s) {
			t.Fatal("read backwards")
		}
	})
}
