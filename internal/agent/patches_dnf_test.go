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

// What yum 3 prints on Amazon Linux 2, which breaks a line where a name or a
// version is wider than its column.
const yum3CheckUpdate = "Loaded plugins: ovl, priorities\n\n" +
	"NetworkManager-dispatcher-routing-rules.noarch\n" +
	"                                         1:1.18.8-1.amzn2.0.1         amzn2-core\n" +
	"OVMF.noarch                              20170228-5.gitc325e41585e3.amzn2.0.1\n" +
	"                                                                      amzn2-core\n" +
	"curl.x86_64                              7.88.1-1.amzn2.0.1           amzn2-core\n"

func TestYumCheckUpdateGoesOnInTheNextLine(t *testing.T) {
	got, err := parseDNFCheckUpdate([]byte(yum3CheckUpdate))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range got {
		names = append(names, p.Name+" "+p.NewVersion)
	}
	want := "NetworkManager-dispatcher-routing-rules.noarch 1:1.18.8-1.amzn2.0.1, OVMF.noarch 20170228-5.gitc325e41585e3.amzn2.0.1, curl.x86_64 7.88.1-1.amzn2.0.1"
	if strings.Join(names, ", ") != want {
		t.Errorf("got %q", names)
	}
}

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
	f.Add([]byte(yum3CheckUpdate))
	f.Fuzz(func(t *testing.T, out []byte) {
		got, _ := parseDNFCheckUpdate(out)
		for _, p := range got {
			if !strings.Contains(p.Name, ".") || p.NewVersion == "" {
				t.Errorf("read %+v", p)
			}
		}
	})
}
