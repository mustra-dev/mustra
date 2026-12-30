package agent

import (
	"reflect"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Windows' arp -a: dashes in the MAC, plus broadcast and multicast entries
// that are addresses rather than devices.
func TestNeighborsFromWindowsArp(t *testing.T) {
	out := `
Interface: 10.0.10.103 --- 0x11
  Internet Address      Physical Address      Type
  10.0.10.1            74-ac-b9-11-22-33     dynamic
  10.0.10.143          26-29-fa-a6-99-9e     dynamic
  10.0.10.255          ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
`
	var got []string
	for _, line := range splitLines(out) {
		ip := ipPattern.FindString(line)
		mac := normalizeMAC(macPattern.FindString(line))
		if ip == "" || mac == "" || notADevice(ip, mac) {
			continue
		}
		got = append(got, ip+"="+mac)
	}
	if len(got) != 2 || got[0] != "10.0.10.1=74:ac:b9:11:22:33" || got[1] != "10.0.10.143=26:29:fa:a6:99:9e" {
		t.Fatalf("got %v", got)
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func TestParseQuser(t *testing.T) {
	out := " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n" +
		">alexe                 console             1  Active      none   10/17/2026 9:02 PM\r\n" +
		" bob                                       2  Disc        1:05   10/16/2026 8:10 AM\r\n"
	loc := time.FixedZone("PDT", -7*3600)
	got := parseQuser(out, loc)
	if len(got) != 2 || got[0].User != "alexe" || got[0].Terminal != "console" || got[0].Started != "2026-10-18T04:02:00Z" ||
		got[1].User != "bob" || got[1].Terminal != "disconnected" {
		t.Fatalf("got %+v", got)
	}
	// The session id and state are what shadowing a session needs.
	if got[0].SessionID != 1 || got[0].State != "Active" || got[1].SessionID != 2 || got[1].State != "Disc" {
		t.Fatalf("session id/state: %+v", got)
	}
	// A two-digit id, as a terminal server has, still parses.
	wide := " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n" +
		" carol                 rdp-tcp#12         14  Active       3   10/17/2026 9:02 PM\r\n"
	if w := parseQuser(wide, loc); len(w) != 1 || w[0].SessionID != 14 || w[0].State != "Active" || w[0].Terminal != "rdp-tcp#12" {
		t.Fatalf("wide: %+v", w)
	}
	if len(parseQuser("No User exists for *\r\n", loc)) != 0 {
		t.Error("nobody signed in")
	}
}

// quser speaks the language of Windows. Only the English header was known, so
// everywhere else nobody was ever signed in.
func TestParseQuserInOtherLanguages(t *testing.T) {
	loc := time.FixedZone("CEST", 2*3600)
	for name, c := range map[string]struct {
		out  string
		want []proto.LoggedInUser
	}{
		"German": {
			" BENUTZERNAME          SITZUNGSNAME       ID  STATUS  LEERLAUF   ANMELDEZEIT\r\n" +
				">anna                  console             1  Aktiv      Kein   17.10.2026 09:02\r\n" +
				" bernd meier                               2  Getr.      1:05   03.04.2026 08:10\r\n",
			[]proto.LoggedInUser{
				{User: "anna", Terminal: "console", SessionID: 1, State: "Active", Started: "2026-10-17T07:02:00Z"},
				{User: "bernd meier", Terminal: "disconnected", SessionID: 2, State: "Disc", Started: "2026-04-03T06:10:00Z"}}},
		"French, in a code page that is not UTF-8": {
			" UTILISATEUR           SESSION            ID  \x90TAT    TEMPS INACT TEMPS SESSION\r\n" +
				">claire                rdp-tcp#3          12  Actif          .  17/10/2026 21:02\r\n",
			[]proto.LoggedInUser{{User: "claire", Terminal: "rdp-tcp#3", SessionID: 12, State: "Active", Started: "2026-10-17T19:02:00Z"}}},
		// Wider in bytes than in characters, which moved every column.
		"a name with umlauts": {
			" BENUTZERNAME          SITZUNGSNAME       ID  STATUS  LEERLAUF   ANMELDEZEIT\r\n" +
				">jürgen.großkreuz-äöü                      3  Getr.      1:05   17.10.2026 09:02\r\n",
			[]proto.LoggedInUser{{User: "jürgen.großkreuz-äöü", Terminal: "disconnected", SessionID: 3, State: "Disc", Started: "2026-10-17T07:02:00Z"}}},
		"Japanese order, and days idle": {
			" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n" +
				" kenji                 console             1  Active    3+02:10  2026/10/17 21:02\r\n",
			[]proto.LoggedInUser{{User: "kenji", Terminal: "console", SessionID: 1, State: "Active", Started: "2026-10-17T19:02:00Z"}}},
		// Signed in is certain, since when is not.
		"a date that reads two ways": {
			" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n" +
				" dave                  console             1  Active      none   03/04/2026 21:02\r\n",
			[]proto.LoggedInUser{{User: "dave", Terminal: "console", SessionID: 1, State: "Active"}}},
	} {
		if got := parseQuser(c.out, loc); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, c.want)
		}
	}
}

func FuzzParseQuser(f *testing.F) {
	f.Add(" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n>alex                  console             1  Active      none   10/17/2026 9:02 PM\r\n")
	f.Add("\n>                      1 2 1.1.1")
	f.Fuzz(func(t *testing.T, out string) {
		for _, u := range parseQuser(out, time.UTC) {
			if u.User == "" || u.Terminal == "" {
				t.Fatalf("a session without a user or a terminal: %+v", u)
			}
		}
	})
}
