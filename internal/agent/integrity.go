package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// File integrity monitoring, hash-baseline half.
//
// FIM splits into real-time event monitoring (inotify /
// ReadDirectoryChangesW) and periodic hash baselining. This is the second
// half, and deliberately so: the baseline is what actually answers "has
// anything changed since last time", it needs no kernel interface, no
// watch descriptors, and no per-OS event plumbing, and it cannot miss a
// change that happened while the agent was down — which is exactly when
// interesting changes happen.
//
// The agent reports the current state of the watched set. The server
// diffs consecutive snapshots, which is where change detection belongs:
// the endpoint would otherwise need durable state to compare against, and
// an attacker who can write the file can write the baseline beside it.

const (
	maxIntegrityBytes = proto.IntegrityHashLimit // hashing a 4 GB log every interval helps nobody
	maxIntegrityDepth = 8
	// Beyond the limit files are counted, not hashed: to this many and for
	// this long.
	maxIntegrityLeft  = 20000
	maxIntegrityCount = 10 * time.Second
)

// integrityPaths are the files whose contents changing is worth knowing
// about — authentication, authorization, scheduled execution, and service
// definitions. Anything an attacker touches to keep access, and anything
// an operator touches by mistake at 2am.
func integrityPaths() []string { return integrityPathsOn(runtime.GOOS) }

func integrityPathsOn(goos string) []string {
	switch goos {
	case "windows":
		return []string{
			`C:\Windows\System32\drivers\etc`,
			`C:\Windows\System32\Tasks`,
		}
	case "darwin":
		return []string{
			"/etc/sudoers", "/etc/sudoers.d", "/etc/hosts", "/etc/ssh",
			"/Library/LaunchDaemons", "/Library/LaunchAgents",
		}
	case "freebsd":
		return append([]string{
			"/etc/passwd", "/etc/group", "/etc/ssh", "/etc/hosts", "/etc/resolv.conf",
			"/etc/crontab", "/etc/cron.d", "/etc/pam.d", "/root/.ssh",
		}, proto.FreeBSDIntegrityPaths...)
	default:
		return []string{
			"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
			"/etc/sudoers", "/etc/sudoers.d",
			"/etc/ssh", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf",
			"/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
			"/etc/systemd/system", "/etc/pam.d", "/etc/security",
			"/etc/apt/sources.list", "/etc/apt/sources.list.d",
			"/etc/yum.repos.d", "/root/.ssh",
		}
	}
}

// integrityList is what one pass found: marshalled a bare list, as servers
// of any version read it, with the cut sent beside it (publishSensor).
type integrityList struct {
	files []proto.IntegrityFile
	cut   *proto.IntegrityCut // nil when the list is whole
	// revision is the watch set the pass was made with.
	revision string
}

func (l integrityList) MarshalJSON() ([]byte, error) { return json.Marshal(l.files) }

func collectIntegrity(ctx context.Context) (integrityList, error) {
	cfg := currentWatch()
	list, err := hashWatched(ctx, append(integrityPaths(), extraWatchPaths()...), cfg.FollowSymlinks, proto.IntegrityLimit)
	if err != nil {
		return integrityList{}, err
	}
	list.revision = cfg.Revision
	seen := make(map[string]bool, len(list.files))
	for _, f := range list.files {
		seen[f.Path] = true
	}
	// Registry keys ride along as pseudo-files: one entry per key whose
	// hash covers its values and subkey names, so the server's diff
	// reports a changed key the way it reports a changed file.
	for _, f := range collectRegistryIntegrity(cfg.RegistryKeys) {
		if !seen[f.Path] {
			seen[f.Path] = true
			list.files = append(list.files, f)
		}
	}
	if list.cut != nil {
		list.cut.Done = append(list.cut.Done, cfg.RegistryKeys...)
	}

	// Stable order so the server's diff compares like with like rather
	// than reporting filesystem iteration order as change.
	sort.Slice(list.files, func(i, j int) bool { return list.files[i].Path < list.files[j].Path })
	return list, nil
}

// hashWatched describes the files at and below roots. Of those in folders it
// takes limit, and then only counts; a file that is watched by its own name is
// always looked at.
func hashWatched(ctx context.Context, roots []string, followSymlinks bool, limit int) (integrityList, error) {
	list := integrityList{files: []proto.IntegrityFile{}}
	seen := map[string]bool{}
	count := 0
	done := make([]string, 0, len(roots))
	var countUntil time.Time
	named := make(map[string]bool, len(roots))
	for _, root := range roots {
		named[root] = true
	}
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		info, err := os.Lstat(root)
		if err != nil {
			done = append(done, root)
			continue // a path this OS doesn't have is not an error
		}
		walk := root
		if !info.IsDir() {
			// The link stays an entry of its own, or pointing it at another
			// folder would only show as that many files changing.
			var followed bool
			walk, followed = watchedFolder(root)
			if f, ok := describeIntegrityFileOpt(root, followSymlinks); ok && !seen[root] {
				f.Followed = followed
				seen[root] = true
				list.files = append(list.files, f)
				count++
			}
			if !followed {
				done = append(done, root)
				continue
			}
		}
		rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
		last := ""
		_ = filepath.WalkDir(walk, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if ctx.Err() != nil {
				return filepath.SkipAll
			}
			if d.IsDir() {
				if strings.Count(filepath.Clean(path), string(os.PathSeparator))-rootDepth > maxIntegrityDepth {
					return filepath.SkipDir
				}
				return nil
			}
			// A file named itself has its own turn, and must not be counted
			// here as one that is left out.
			if seen[path] || named[path] {
				last = path
				return nil
			}
			if list.cut == nil && count >= limit {
				list.cut = &proto.IntegrityCut{Root: root, After: last}
				countUntil = time.Now().Add(maxIntegrityCount)
			}
			if list.cut != nil {
				if list.cut.Left >= maxIntegrityLeft || time.Now().After(countUntil) {
					return filepath.SkipAll
				}
				seen[path] = true
				list.cut.Left++
				return nil
			}
			last = path
			if f, ok := describeIntegrityFileOpt(path, followSymlinks); ok {
				seen[path] = true
				list.files = append(list.files, f)
				count++
			}
			return nil
		})
		if list.cut == nil {
			done = append(done, root)
		}
	}
	// The server takes a file that is missing from the list as removed, so a
	// list cut short by the time limit is no list.
	if err := ctx.Err(); err != nil {
		return integrityList{}, err
	}
	if list.cut != nil {
		list.cut.Done = done
	}
	return list, nil
}

func describeIntegrityFile(path string) (proto.IntegrityFile, bool) {
	return describeIntegrityFileOpt(path, false)
}

// describeIntegrityFileOpt is describeIntegrityFile with the watchlist's
// follow-symlinks choice: when set, a symlink is described by what it
// points at (contents hashed), while the target it names is still kept so
// a repointed link remains a visible change.
func describeIntegrityFileOpt(path string, followSymlinks bool) (proto.IntegrityFile, bool) {
	// Lstat, not Stat: a symlink repointed at something else is itself a
	// change worth seeing, and following it would hide the swap.
	info, err := os.Lstat(path)
	if err != nil {
		return proto.IntegrityFile{}, false
	}
	if followSymlinks && info.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		// As for a folder (watchedFolder): not to where reading never ends.
		resolved, rerr := filepath.EvalSymlinks(path)
		if tinfo, err := os.Stat(path); err == nil && rerr == nil && tinfo.Mode().IsRegular() && !inSystemFS(resolved) {
			f := proto.IntegrityFile{Path: path, Size: tinfo.Size(), Mode: tinfo.Mode().String(),
				Modified: tinfo.ModTime().UTC().Format(time.RFC3339), SymlinkTarget: target}
			f.Owner, f.Group = fileOwner(tinfo)
			if tinfo.Size() <= maxIntegrityBytes {
				if sum, err := hashFile(resolved); err == nil {
					f.Hash = sum
				}
			}
			return f, true
		}
	}
	f := proto.IntegrityFile{
		Path:     path,
		Size:     info.Size(),
		Mode:     info.Mode().String(),
		Modified: info.ModTime().UTC().Format(time.RFC3339),
	}
	f.Owner, f.Group = fileOwner(info)

	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(path); err == nil {
			f.SymlinkTarget = target
		}
		return f, true
	}
	if !info.Mode().IsRegular() {
		return f, true
	}
	if info.Size() > maxIntegrityBytes {
		f.Hash = "" // too big to hash; size and mtime still catch a change
		return f, true
	}
	if sum, err := hashFile(path); err == nil {
		f.Hash = sum
	}
	return f, true
}

func hashFile(path string) (string, error) {
	fh, err := openContent(path)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	h := sha256.New()
	// Bounded, as the file can be growing, or not be the one that was looked at.
	n, err := io.Copy(h, io.LimitReader(fh, maxIntegrityBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxIntegrityBytes {
		return "", errors.New("the file is too large to hash")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
