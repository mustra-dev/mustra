package agent

import (
	"strings"
	"testing"
)

// What dnf 4 prints on Rocky Linux 9 with an update and a replacement.
const dnf4CheckUpdate = "loc                                             115 kB/s | 1.2 kB     00:00    \n" +
	"Last metadata expiration check: 0:00:01 ago on Tue 29 Dec 2026 10:00:00 AM UTC.\n\n" +
	"plain.noarch                                    1.1-1 loc    \n" +
	"Obsoleting Packages\n" +
	"newtool.noarch                                  2.0-1 loc    \n" +
	"    oldtool.noarch                              1.0-1 @System\n"

func TestDNFCheckUpdateListsOnlyUpdates(t *testing.T) {
	for name, out := range map[string]string{
		"dnf4": dnf4CheckUpdate,
		"dnf5": "Upgrades\nplain.noarch 1.1-1 loc\n",
	} {
		got, err := parseDNFCheckUpdate([]byte(out))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Name != "plain.noarch" || got[0].NewVersion != "1.1-1" {
			t.Errorf("%s: %+v, want plain.noarch 1.1-1 alone", name, got)
		}
	}
}

func FuzzParseDNFCheckUpdate(f *testing.F) {
	f.Add([]byte(dnf4CheckUpdate))
	f.Fuzz(func(t *testing.T, out []byte) {
		got, _ := parseDNFCheckUpdate(out)
		for _, p := range got {
			if !strings.Contains(p.Name, ".") || p.NewVersion == "" {
				t.Errorf("read %+v", p)
			}
		}
	})
}
