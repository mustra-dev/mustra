package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// An endpoint with more watched files than it hashes sends the first ones. A
// new file near the start pushes others off the end, and those are not
// removed; nor is a file new because one before it went.
func TestIntegrityListCutShort(t *testing.T) {
	f := newMCPFixture(t)
	at := time.Now().Add(-time.Hour)
	changes := func() []string {
		t.Helper()
		list, err := f.st.ListIntegrityChanges(f.ctx, 10000)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range list {
			if c.AgentID == f.agent {
				out = append(out, c.Kind+" "+c.Path)
			}
		}
		slices.Sort(out)
		return out
	}
	var told []string
	send := func(when string, cut *proto.IntegrityCut, paths []string, want ...string) {
		t.Helper()
		files := make([]proto.IntegrityFile, 0, len(paths))
		for _, p := range paths {
			files = append(files, proto.IntegrityFile{Path: p, Hash: "h", Mode: "-rw-------"})
		}
		data, _ := json.Marshal(files)
		at = at.Add(time.Minute)
		if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorIntegrity, Timestamp: at, Data: data, IntegrityCut: cut}, at); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		told = append(told, want...)
		slices.Sort(told)
		if got := changes(); !slices.Equal(got, told) {
			t.Errorf("%s: changes %q, want %q", when, got, told)
			told = got
		}
	}
	cut := func(after string, left int) *proto.IntegrityCut {
		return &proto.IntegrityCut{Done: []string{"/etc/passwd", "/etc/ssh"}, Root: "/srv", After: after, Left: left}
	}
	send("first", cut("/srv/c", 2), []string{"/etc/passwd", "/etc/ssh/a", "/srv/a", "/srv/b", "/srv/c"})
	send("a new file near the start", cut("/srv/b", 3), []string{"/etc/passwd", "/etc/ssh/a", "/etc/ssh/new", "/srv/a", "/srv/b"}, "added /etc/ssh/new")
	send("two files fewer", cut("/srv/d", 1), []string{"/etc/ssh/a", "/srv/a", "/srv/c", "/srv/d"},
		"removed /etc/passwd", "removed /etc/ssh/new", "removed /srv/b")
	send("the limit is no longer reached", nil, []string{"/etc/ssh/a", "/srv/a", "/srv/c", "/srv/d", "/srv/e"})
	send("a whole list again", nil, []string{"/etc/ssh/a", "/srv/a", "/srv/c", "/srv/e", "/srv/f"}, "removed /srv/d", "added /srv/f")

	// An agent before 1.33.0 does not say that its list ends early. What the
	// first list of its successor adds is not new.
	full := []string{}
	for i := range proto.IntegrityLimit {
		full = append(full, fmt.Sprintf("/etc/ssh/%05d", i))
	}
	_ = f.st.DeleteAgent(f.ctx, f.agent)
	if err := f.st.UpsertOnRegister(f.ctx, f.agent, proto.AgentInfo{Hostname: f.host, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	told = nil
	reader := f.user(auth.PermFleetRead)
	incomplete := func() *integrityIncomplete {
		t.Helper()
		var out integrityResponse
		if w := f.route(reader, "GET /api/integrity", "", ""); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		for _, x := range out.Incomplete {
			if x.AgentID == f.agent {
				return &x
			}
		}
		return nil
	}
	send("an old agent", nil, full)
	if x := incomplete(); x == nil || x.Known || x.Files != proto.IntegrityLimit {
		t.Errorf("a full list of an old agent: %+v", x)
	}
	send("updated", &proto.IntegrityCut{Done: []string{"/etc/ssh", "/etc/hosts"}, Root: "/srv", Left: 7}, append(full, "/etc/hosts"))
	if x := incomplete(); x == nil || !x.Known || x.Left != 7 || x.Root != "/srv" || x.Hostname != f.host {
		t.Errorf("a list that says where it ends: %+v", x)
	}
	send("whole", nil, []string{"/etc/hosts"}, func() (gone []string) {
		for _, p := range full {
			gone = append(gone, "removed "+p)
		}
		return gone
	}()...)
	if x := incomplete(); x != nil {
		t.Errorf("a whole list: %+v", x)
	}

	// The cut is what an endpoint says: nothing in it may stop the list.
	send("hostile", &proto.IntegrityCut{Done: slices.Repeat([]string{"a\x00\xff" + strings.Repeat("x", 9000)}, 5000), Root: "\x00", Left: -5}, []string{"/etc/hosts"})
	if x := incomplete(); x == nil || x.Left != 0 || strings.Contains(x.Root, "\x00") {
		t.Errorf("hostile: %+v", x)
	}
}
