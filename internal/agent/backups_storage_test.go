package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// fakePVE is a node with one guest and two backup storages. What "remote"
// does is read from the file it returns: ok, error, inactive or disabled.
func fakePVE(t *testing.T) (set func(string)) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for pvesh")
	}
	dir := t.TempDir()
	mood := filepath.Join(dir, "mood")
	script := `#!/bin/sh
mood=$(cat '` + mood + `')
case "$2" in
*/qemu) echo '[{"vmid":101,"name":"web","status":"running"}]' ;;
*/lxc|*/tasks) echo '[]' ;;
*/config) echo '{}' ;;
*/storage/local/content) echo '[{"vmid":101,"ctime":1700000000,"size":1}]' ;;
*/storage/remote/content)
  [ "$mood" = ok ] || exit 1
  echo '[{"vmid":101,"ctime":1790000000,"size":2}]' ;;
*/storage)
  active=1 enabled=1
  [ "$mood" = inactive ] && active=0
  [ "$mood" = disabled ] && active=0 enabled=0
  echo '[{"storage":"local","active":1,"enabled":1},{"storage":"remote","active":'$active',"enabled":'$enabled'}]' ;;
esac
`
	path := filepath.Join(dir, "pvesh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := pveshPath
	pveshPath = path
	backupStorages.keep(nil)
	t.Cleanup(func() { pveshPath = old; backupStorages.keep(nil) })
	return func(s string) {
		if err := os.WriteFile(mood, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A backup server that does not answer for a moment has not lost its
// backups: without them the guest's last one would be the old local one, and
// the server would alert about it.
func TestAnUnreachableBackupStorageKeepsItsBackups(t *testing.T) {
	set := fakePVE(t)
	for _, step := range []struct {
		mood, last string
		backups    int
	}{
		{"ok", "remote", 2}, {"error", "remote", 2}, {"inactive", "remote", 2}, {"inactive", "remote", 2},
		{"inactive", "remote", 2}, {"inactive", "remote", 2}, {"ok", "remote", 2},
		{"disabled", "local", 1}, // taken out of use, not out of reach
	} {
		set(step.mood)
		got, err := collectBackups(t.Context())
		if err != nil || len(got) != 1 || got[0].LastStorage != step.last || got[0].Backups != step.backups {
			t.Fatalf("the storage is %s: %+v, %v", step.mood, got, err)
		}
	}
}

// Not read since the agent started, what it holds is unknown: the server
// keeps the report it has, for a while.
func TestABackupStorageNeverReadIsNotReportedAsEmpty(t *testing.T) {
	set := fakePVE(t)
	set("inactive")
	var got []proto.BackupGuest
	var err error
	for i := 1; i <= storageGrace; i++ {
		if got, err = collectBackups(t.Context()); err == nil {
			t.Fatalf("collection %d: %+v", i, got)
		}
	}
	if got, err = collectBackups(t.Context()); err != nil || len(got) != 1 || got[0].LastStorage != "local" {
		t.Fatalf("a storage that stays away: %+v, %v", got, err)
	}
}
