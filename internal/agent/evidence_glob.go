package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Recursive evidence patterns: ** stands for any number of folders, none
// included (/var/www/**/*.php, C:\Users\**\*.lnk). A pattern without ** is
// still filepath.Glob's.

const (
	// evidenceMaxEntries and evidenceWalkTime bound the search over all of a
	// job's recursive patterns; the job's file cap bounds what it returns.
	evidenceMaxEntries = 1_000_000
	evidenceWalkTime   = 10 * time.Minute
	// evidenceMaxNotes bounds what the search adds to the manifest about
	// folders it could not read and links it did not follow.
	evidenceMaxNotes = 200
)

var errEvidenceWalkStop = errors.New("evidence search limit reached")

// evidenceWalk is the state one job's recursive patterns share.
type evidenceWalk struct {
	ctx      context.Context
	deadline time.Time
	entries  int // still allowed
	files    int // still allowed
	// staging is where the artifact is being written: collecting it would
	// copy it into itself.
	staging   string
	skipMount func(string) bool
	truncated bool
	notes     int
	skipped   []proto.EvidenceSkip
}

func newEvidenceWalk(ctx context.Context, maxFiles int, staging string) *evidenceWalk {
	if maxFiles <= 0 {
		maxFiles = evidenceDefaultMaxFiles
	}
	w := &evidenceWalk{ctx: ctx, deadline: time.Now().Add(evidenceWalkTime), entries: evidenceMaxEntries, files: maxFiles,
		staging: staging, skipMount: sbomMountFilter()}
	if abs, err := filepath.Abs(staging); err == nil {
		w.staging = abs
	}
	if resolved, err := filepath.EvalSymlinks(w.staging); err == nil {
		w.staging = resolved // the search runs over resolved paths
	}
	if w.skipMount == nil {
		w.skipMount = func(string) bool { return false }
	}
	return w
}

func (w *evidenceWalk) note(path, reason string) {
	if w.notes++; w.notes <= evidenceMaxNotes {
		w.skipped = append(w.skipped, proto.EvidenceSkip{Path: path, Reason: reason})
	}
}

func (w *evidenceWalk) stop(path, reason string) error {
	w.truncated = true
	w.skipped = append(w.skipped, proto.EvidenceSkip{Path: path, Reason: reason})
	return errEvidenceWalkStop
}

// find returns the regular files a recursive pattern matches. The part before
// the first wildcard is the operator's own and may go through links; below it
// none is followed, so the search stays in the tree and cannot loop.
func (w *evidenceWalk) find(pattern string) ([]string, error) {
	windows := runtime.GOOS == "windows"
	if err := proto.CheckEvidencePattern(pattern, windows); err != nil {
		return nil, err
	}
	pattern = filepath.Clean(pattern)
	sep := string(filepath.Separator)
	base := filepath.VolumeName(pattern) + sep
	segs := strings.Split(strings.TrimPrefix(pattern, base), sep)
	for len(segs) > 0 && !hasGlob(segs[0]) {
		base = filepath.Join(base, segs[0])
		segs = segs[1:]
	}
	root, err := filepath.EvalSymlinks(base)
	if err != nil {
		return nil, err
	}
	fixed := slices.Index(segs, "**") // folders every match has under root
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if w.ctx.Err() != nil {
			return w.ctx.Err()
		}
		if w.entries--; w.entries < 0 {
			return w.stop(path, fmt.Sprintf("the search stopped here after %d files and folders", evidenceMaxEntries))
		}
		if w.entries%256 == 0 && time.Now().After(w.deadline) {
			return w.stop(path, "the search stopped here after "+evidenceWalkTime.String())
		}
		if err != nil {
			w.note(path, err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		parts := strings.Split(rel, sep)
		if d.IsDir() {
			switch {
			case path == w.staging:
				return fs.SkipDir
			case len(parts) <= fixed && !evidenceSegment(segs[len(parts)-1], d.Name()):
				return fs.SkipDir
			case w.skipMount(path):
				w.note(path, "a network or virtual filesystem; name it in the pattern to search it")
				return fs.SkipDir
			}
			return nil
		}
		if !matchEvidenceSegments(segs, parts) {
			return nil
		}
		if !d.Type().IsRegular() {
			w.note(path, "not a regular file ("+d.Type().String()+"), not followed")
			return nil
		}
		if w.files <= 0 {
			return w.stop(path, "the file cap was reached; this and everything after it were left out")
		}
		w.files--
		files = append(files, path)
		return nil
	})
	if err != nil && !errors.Is(err, errEvidenceWalkStop) {
		return files, err
	}
	return files, nil
}

// matchEvidenceSegments matches a path's parts against a pattern's. On a
// mismatch only the last ** can usefully take one more folder, which keeps
// this from backtracking exponentially over many of them.
func matchEvidenceSegments(segs, parts []string) bool {
	i, j, star, mark := 0, 0, -1, 0
	for j < len(parts) {
		switch {
		case i < len(segs) && segs[i] == "**":
			star, mark = i, j
			i++
		case i < len(segs) && evidenceSegment(segs[i], parts[j]):
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(segs) && segs[i] == "**" {
		i++
	}
	return i == len(segs)
}

func evidenceSegment(pattern, name string) bool {
	if runtime.GOOS == "windows" {
		pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	}
	ok, _ := filepath.Match(pattern, name)
	return ok
}
