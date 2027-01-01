package server

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Agents before 1.36.0 list only the link of a watched folder that is one. The
// files their successor finds behind it are the baseline, not new files.
func TestIntegrityFolderBehindALinkIsABaseline(t *testing.T) {
	f := newMCPFixture(t)
	send := f.integritySender(t)
	link := func(target string, followed bool) proto.IntegrityFile {
		return proto.IntegrityFile{Path: "/srv", Mode: "Lrwxrwxrwx", SymlinkTarget: target, Followed: followed}
	}
	file := watchedFile
	hosts := file("/etc/hosts")
	send("an older agent", []proto.IntegrityFile{hosts, link("/disk2", false)})
	send("its successor", []proto.IntegrityFile{hosts, link("/disk2", true), file("/srv/a"), file("/srv/b"), file("/srvx")}, "added /srvx")
	send("a file comes and one goes", []proto.IntegrityFile{hosts, link("/disk2", true), file("/srv/a"), file("/srv/c"), file("/srvx")},
		"added /srv/c", "removed /srv/b")
	send("the older agent again", []proto.IntegrityFile{hosts, link("/disk2", false), file("/srvx")})
	send("and its successor", []proto.IntegrityFile{hosts, link("/disk2", true), file("/srv/a"), file("/srvx")})
	send("the folder is empty", []proto.IntegrityFile{hosts, link("/disk2", true), file("/srvx")}, "removed /srv/a")
	send("and filled", []proto.IntegrityFile{hosts, link("/disk2", true), file("/srv/new"), file("/srvx")}, "added /srv/new")
	// Pointed elsewhere, what is behind it did change.
	send("pointed elsewhere", []proto.IntegrityFile{hosts, link("/disk3", true), file("/srv/x"), file("/srvx")},
		"modified /srv", "added /srv/x", "removed /srv/new")
	// A link that is new is not one an older agent left unread.
	send("a new link", []proto.IntegrityFile{hosts, link("/disk3", true), {Path: "/opt", Mode: "Lrwxrwxrwx", SymlinkTarget: "/disk4", Followed: true},
		file("/opt/evil"), file("/srv/x"), file("/srvx")}, "added /opt", "added /opt/evil")
}

// Agents from 1.44.0 watch more of FreeBSD. What they find there at first is
// the baseline; what comes later is a change.
func TestPathsAnUpdatedFreeBSDAgentWatchesAreABaseline(t *testing.T) {
	f := newMCPFixture(t)
	send := f.integritySender(t)
	passwd, master := watchedFile("/etc/passwd"), watchedFile("/etc/master.passwd")
	rc, cron := watchedFile("/usr/local/etc/rc.d/nginx"), watchedFile("/var/cron/tabs/root")
	send("an older agent", []proto.IntegrityFile{passwd})
	send("its successor", []proto.IntegrityFile{passwd, master, rc, watchedFile("/etc/ssh/new")}, "added /etc/ssh/new")
	send("the first crontab", []proto.IntegrityFile{passwd, master, rc, cron, watchedFile("/etc/ssh/new")}, "added /var/cron/tabs/root")
}

func watchedFile(path string) proto.IntegrityFile {
	return proto.IntegrityFile{Path: path, Mode: "-rw-------", Hash: "h"}
}

// integritySender sends the endpoint's lists one after the other, and checks
// the changes found in each.
func (f *mcpFixture) integritySender(t *testing.T) func(string, []proto.IntegrityFile, ...string) {
	at := time.Now().Add(-time.Hour)
	var told []string
	return func(when string, files []proto.IntegrityFile, want ...string) {
		t.Helper()
		data, _ := json.Marshal(files)
		at = at.Add(time.Minute)
		if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorIntegrity, Timestamp: at, Data: data}, at); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		list, err := f.st.ListIntegrityChanges(f.ctx, 10000)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, c := range list {
			if c.AgentID == f.agent {
				got = append(got, c.Kind+" "+c.Path)
			}
		}
		slices.Sort(got)
		told = append(told, want...)
		slices.Sort(told)
		if !slices.Equal(got, told) {
			t.Errorf("%s: changes %q, want %q", when, got, told)
			told = got
		}
	}
}
