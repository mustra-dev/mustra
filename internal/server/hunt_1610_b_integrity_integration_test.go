package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The agent names files as the system does, whatever way the watchlist spells
// the folder. Every file of a folder written as C:/inetpub was reported as
// added when the watchlist arrived, and as removed when it was taken away.
func TestAWatchedFolderIsKnownHoweverItIsSpelled(t *testing.T) {
	for given, file := range map[string]string{
		"C:/inetpub":         `C:\inetpub\web.config`,
		`C:\sites\\shop\`:    `C:\sites\shop\web.config`,
		"/srv//www":          "/srv/www/index.html",
		"/srv/old/../other/": "/srv/other/index.html",
	} {
		f := newIntegrityFeed(t)
		var list store.Watchlist
		none := f.watch(&list, false, "/unrelated")
		f.send(none, plainFile("/etc/hosts", "a"))
		f.send(none, plainFile("/etc/hosts", "a"))
		now := f.watch(&list, false, given)
		f.want(given+" watched", f.send(now, plainFile("/etc/hosts", "a"), plainFile(file, "a")))
		now = f.watch(&list, false, "/unrelated")
		f.want(given+" not watched any more", f.send(now, plainFile("/etc/hosts", "a")))
	}
}

// A program that holds a file open keeps the agent from hashing it, often on
// Windows. What was written to it then was in neither of the two comparisons.
func TestAChangeIsSeenWhileAFileCannotBeRead(t *testing.T) {
	f := newIntegrityFeed(t)
	file := func(hash, modified string) proto.IntegrityFile {
		x := plainFile(`C:\Windows\System32\drivers\etc\hosts`, hash)
		x.Modified = modified
		return x
	}
	const path = `C:\Windows\System32\drivers\etc\hosts`
	f.send(nil, file("a", "2027-01-01T10:00:00Z"))
	f.want("locked", f.send(nil, file("", "2027-01-01T10:00:00Z")))
	f.want("readable again and the same", f.send(nil, file("a", "2027-01-01T10:00:00Z")))
	f.want("written to and locked", f.send(nil, file("", "2027-01-01T11:00:00Z")), "modified "+path)
	f.want("readable again", f.send(nil, file("b", "2027-01-01T11:00:00Z")))
	f.want("locked once more", f.send(nil, file("", "2027-01-01T11:00:00Z")))
	f.want("written to before it was readable", f.send(nil, file("c", "2027-01-01T12:00:00Z")), "modified "+path)
}
