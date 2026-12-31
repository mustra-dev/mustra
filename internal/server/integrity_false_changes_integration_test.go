package server

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// integrityFeed sends integrity snapshots of one endpoint and answers the
// changes each was found to hold.
type integrityFeed struct {
	*mcpFixture
	at   time.Time
	seen map[string]bool
}

func newIntegrityFeed(t *testing.T) *integrityFeed {
	return &integrityFeed{mcpFixture: newMCPFixture(t), at: time.Now().Add(-time.Hour), seen: map[string]bool{}}
}

func (f *integrityFeed) send(revision *string, files ...proto.IntegrityFile) []store.IntegrityChange {
	f.t.Helper()
	data, _ := json.Marshal(files)
	f.at = f.at.Add(time.Minute)
	if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorIntegrity, Timestamp: f.at, Data: data, WatchRevision: revision}, f.at); err != nil {
		f.t.Fatal(err)
	}
	list, err := f.st.ListIntegrityChanges(f.ctx, 10000)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []store.IntegrityChange
	for _, c := range list {
		if c.AgentID == f.agent && !f.seen[c.ID] {
			f.seen[c.ID] = true
			out = append(out, c)
		}
	}
	return out
}

func (f *integrityFeed) want(when string, got []store.IntegrityChange, want ...string) {
	f.t.Helper()
	is := []string{}
	for _, c := range got {
		is = append(is, c.Kind+" "+c.Path)
	}
	slices.Sort(is)
	slices.Sort(want)
	if !slices.Equal(is, want) {
		f.t.Errorf("%s: changes %q, want %q", when, is, want)
	}
}

// watch makes the endpoint's watch set these paths and answers its revision.
func (f *integrityFeed) watch(list *store.Watchlist, follow bool, paths ...string) *string {
	f.t.Helper()
	if list.ID == "" {
		*list = store.Watchlist{ID: idgen.New("wl-"), Name: idgen.New("feed "), RegistryKeys: []string{}, CreatedBy: "test"}
	}
	list.Paths, list.FollowSymlinks = paths, follow
	if err := f.st.UpsertWatchlist(f.ctx, *list); err != nil {
		f.t.Fatal(err)
	}
	group := idgen.New("cgrp-")
	if _, err := f.st.UpsertComputerGroup(f.ctx, store.ComputerGroup{ID: group, Name: group, Kind: "static", MatchMode: "all", MemberIDs: []string{f.agent}}); err != nil {
		f.t.Fatal(err)
	}
	m := store.IntegrityMonitor{ID: "mon-" + list.ID, Name: "feed " + list.ID, WatchlistID: list.ID, GroupIDs: []string{group}, Enabled: true, CreatedBy: "test"}
	if err := f.st.UpsertIntegrityMonitor(f.ctx, m); err != nil {
		f.t.Fatal(err)
	}
	f.s.invalidateWatchRoots()
	rev, _, err := f.s.watchRootsFor(f.ctx, f.agent)
	if err != nil {
		f.t.Fatal(err)
	}
	return &rev
}

func plainFile(path, hash string) proto.IntegrityFile {
	return proto.IntegrityFile{Path: path, Mode: "-rw-r--r--", Hash: hash, Size: 1, Owner: "root", Group: "root"}
}

// An endpoint that was away when its watchlist changed first sends a list it
// made with the old one. What the new watchlist covers is still the baseline
// once it arrives, and not that many files added.
func TestAWatchlistReachesAnEndpointThatWasAway(t *testing.T) {
	f := newIntegrityFeed(t)
	var list store.Watchlist
	hosts := plainFile("/etc/hosts", "a")
	old := f.watch(&list, false, "/srv/old")
	f.want("the first list", f.send(old, hosts, plainFile("/srv/old/x", "a")))
	f.want("the second", f.send(old, hosts, plainFile("/srv/old/x", "a")))

	now := f.watch(&list, false, "/srv/new")
	f.want("made before the change arrived", f.send(old, hosts, plainFile("/srv/old/x", "b"), plainFile("/srv/old/y", "a")),
		"modified /srv/old/x", "added /srv/old/y")
	f.want("made with the new watchlist", f.send(now, hosts, plainFile("/srv/new/1", "a"), plainFile("/srv/new/2", "a")))
	f.want("a change after it", f.send(now, hosts, plainFile("/srv/new/1", "b"), plainFile("/srv/new/3", "a")),
		"modified /srv/new/1", "removed /srv/new/2", "added /srv/new/3")

	// An agent before 1.40.0 does not say which one it used.
	f.watch(&list, false, "/srv/third")
	f.want("an older agent", f.send(nil, hosts, plainFile("/srv/third/1", "a")))
	f.want("and its next", f.send(nil, hosts, plainFile("/srv/third/1", "a"), plainFile("/srv/third/2", "a")), "added /srv/third/2")
}

// Following links describes a link by what it leads to. Switching that on or
// off changes how files are read, not the files.
func TestFollowingLinksIsNoChangeToThem(t *testing.T) {
	f := newIntegrityFeed(t)
	var list store.Watchlist
	link := proto.IntegrityFile{Path: "/srv/w/link", Mode: "Lrwxrwxrwx", Size: 9, Owner: "root", Group: "root", SymlinkTarget: "/opt/file"}
	through := proto.IntegrityFile{Path: "/srv/w/link", Mode: "-rw-r-----", Size: 400, Owner: "app", Group: "app", Hash: "h", SymlinkTarget: "/opt/file"}
	other := plainFile("/srv/w/file", "a")
	off := f.watch(&list, false, "/srv/w")
	f.send(off, link, other)
	f.send(off, link, other)
	on := f.watch(&list, true, "/srv/w")
	f.want("links are followed", f.send(on, through, plainFile("/srv/w/file", "b")), "modified /srv/w/file")
	changed := through
	changed.Hash = "i"
	f.want("what one leads to changed", f.send(on, changed, plainFile("/srv/w/file", "b")), "modified /srv/w/link")
	moved := link
	moved.SymlinkTarget = "/tmp/evil"
	off = f.watch(&list, false, "/srv/w")
	f.want("not followed any more, and repointed", f.send(off, moved, plainFile("/srv/w/file", "b")), "modified /srv/w/link")
	f.want("a link becomes a link to something readable", f.send(off, through, plainFile("/srv/w/file", "b")),
		"modified /srv/w/link", "modified /srv/w/link", "modified /srv/w/link", "modified /srv/w/link")
}

// A change is explained by work that changes files. Asking the person at the
// endpoint something, or collecting evidence there, is no such work, and
// neither is a job that has not begun.
func TestOnlyWorkThatChangesFilesExplainsAChange(t *testing.T) {
	f := newIntegrityFeed(t)
	f.send(nil, plainFile("/etc/hosts", "0"))
	act := func(kind string) string {
		id := idgen.New("act-")
		if err := f.st.StartAgentAction(f.ctx, store.AgentAction{ID: id, RunID: idgen.New("run-"), AgentID: f.agent, Kind: kind, Summary: kind, RequestedBy: "t"}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	hash := 0
	expected := func(when string, want bool) {
		t.Helper()
		hash++
		got := f.send(nil, plainFile("/etc/hosts", string(rune('a'+hash))))
		if len(got) != 1 || got[0].Expected != want {
			t.Errorf("%s: %+v, want expected=%v", when, got, want)
		}
	}
	for _, kind := range []string{"end_user_notification", "survey", "evidence", "live_response"} {
		act(kind)
		expected(kind, false)
	}
	if err := f.st.QueueAgentActions(f.ctx, []store.AgentAction{{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: f.agent, Kind: "software_install", Summary: "queued", RequestedBy: "t"}}); err != nil {
		t.Fatal(err)
	}
	expected("an installation that has not started", false)
	id := act("software_install")
	for range 8 { // more than the newest few actions were looked at
		act("survey")
	}
	expected("an installation under way", true)
	if err := f.st.FinishAgentAction(f.ctx, f.agent, id, "failed", "half way"); err != nil {
		t.Fatal(err)
	}
	expected("one that failed half way", true)
}
