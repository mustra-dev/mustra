package server

import (
	"testing"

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
