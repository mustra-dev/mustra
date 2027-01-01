package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// File integrity: the server diffs consecutive snapshots.
//
// Change detection lives here rather than on the endpoint for a reason
// worth stating: an attacker who can rewrite /etc/sudoers can also rewrite
// a baseline file sitting next to it. Keeping the previous state on the
// server means the comparison is made somewhere the endpoint cannot reach.
//
// The other half of making FIM usable is suppressing expected change. A
// file that changed during a deployment mustra itself ran is not a finding
// — it is the deployment working. Those are labelled rather than hidden,
// so the record stays complete but the list stays readable.

type integrityChange struct {
	AgentID        string     `json:"agent_id"`
	Hostname       string     `json:"hostname"`
	Path           string     `json:"path"`
	Kind           string     `json:"kind"` // added | removed | modified
	What           string     `json:"what"` // which attribute changed
	Was            string     `json:"was,omitempty"`
	Now            string     `json:"now,omitempty"`
	DetectedAt     time.Time  `json:"detected_at"`
	Expected       bool       `json:"expected"`
	Because        string     `json:"because,omitempty"`
	ID             string     `json:"id"`
	Labels         []string   `json:"labels"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
}

// integrityResponse is what GET /api/integrity answers.
type integrityResponse struct {
	// Changes are the newest 500 the filters match.
	Changes  []integrityChange `json:"changes"`
	Coverage integrityCoverage `json:"coverage"`
	// Incomplete are the endpoints that watch more files than they hash.
	Incomplete         []integrityIncomplete  `json:"incomplete"`
	Metrics            store.IntegrityMetrics `json:"metrics"`
	ReportingEndpoints int                    `json:"reporting_endpoints"`
	// Total counts every recorded change, whatever the filters.
	Total int `json:"total"`
	// Matching counts the changes the filters match, listed or not.
	Matching int `json:"matching"`
	// Unexpected counts every unexpected change, whatever the filters.
	Unexpected   int `json:"unexpected"`
	WatchedFiles int `json:"watched_files"`
}

// integrityIncomplete is an endpoint whose list of hashed files ends before
// the watched files do.
type integrityIncomplete struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	// Files is how many are in the list.
	Files int `json:"files"`
	// Known is false for an agent before 1.33.0, which does not say whether
	// its full list is all there is. The fields below are then empty.
	Known bool `json:"known"`
	// Left counts the files that are not hashed, up to 20,000.
	Left int `json:"left"`
	// Root is the watched folder in which the list ends, After the last file
	// looked at there.
	Root  string `json:"root,omitempty"`
	After string `json:"after,omitempty"`
}

// integrityCoverage counts the endpoints reporting watch status, those
// with a watch list, and those that have applied it.
type integrityCoverage struct {
	Applied   int `json:"applied"`
	Monitored int `json:"monitored"`
	Total     int `json:"total"`
}

func (s *Server) handleIntegrity(w http.ResponseWriter, r *http.Request) {
	// Filtered here rather than on the page: the newest 500 can all be
	// expected changes, with the unexpected ones behind them.
	q := r.URL.Query()
	filter := store.IntegrityFilter{
		Unexpected: q.Get("unexpected") == "true", Open: q.Get("open") == "true",
		Search: strings.TrimSpace(q.Get("q")),
	}
	changes, err := s.store.FilterIntegrityChanges(r.Context(), filter, 500)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	counts, err := s.store.CountIntegrityChanges(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows, err := s.store.ListSensorDataForSensor(r.Context(), string(proto.SensorIntegrity))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	cuts, err := s.store.IntegrityCuts(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	status, statusErr := s.watchStatus(r.Context())
	// These say so when their list is not whole.
	says := map[string]bool{}
	for _, row := range status {
		says[row.AgentID] = versionIsNewer(row.AgentVersion, "1.32.99")
	}

	watched, reporting := 0, 0
	incomplete := []integrityIncomplete{}
	for _, row := range rows {
		var files []proto.IntegrityFile
		if err := json.Unmarshal(row.Data, &files); err != nil {
			continue
		}
		reporting++
		watched += len(files)
		if cut := cuts[row.AgentID]; cut != nil {
			incomplete = append(incomplete, integrityIncomplete{AgentID: row.AgentID, Hostname: row.Hostname, Files: len(files),
				Known: true, Left: cut.Left, Root: cut.Root, After: cut.After})
		} else if len(files) >= proto.IntegrityLimit && !says[row.AgentID] {
			incomplete = append(incomplete, integrityIncomplete{AgentID: row.AgentID, Hostname: row.Hostname, Files: len(files)})
		}
	}

	out := make([]integrityChange, 0, len(changes))
	for _, c := range changes {
		out = append(out, integrityChange{
			AgentID: c.AgentID, Hostname: c.Hostname, Path: c.Path, Kind: c.Kind,
			What: c.What, Was: c.Was, Now: c.Now, DetectedAt: c.DetectedAt,
			Expected: c.Expected, Because: c.Because,
			ID: c.ID, Labels: c.Labels, AcknowledgedAt: c.AcknowledgedAt, AcknowledgedBy: c.AcknowledgedBy,
		})
	}
	metrics, err := s.store.IntegrityMetricsSince(r.Context(), time.Now().Add(-7*24*time.Hour))
	if err != nil {
		s.logger.Warn("integrity metrics", "error", err)
	}
	monitored, applied, total := 0, 0, 0
	if statusErr == nil {
		total = len(status)
		for _, row := range status {
			if row.WantRevision != "" {
				monitored++
				if row.Applied {
					applied++
				}
			}
		}
	}
	writeJSONResponse(w, integrityResponse{
		Changes: out, Total: counts.Total, Matching: counts.Matching, Unexpected: counts.Unexpected,
		WatchedFiles: watched, ReportingEndpoints: reporting, Incomplete: incomplete,
		Metrics: metrics, Coverage: integrityCoverage{Total: total, Monitored: monitored, Applied: applied},
	})
}

// diffIntegritySnapshot compares a newly-arrived snapshot with the stored
// one and returns what changed, with the watch baseline that goes with it.
// Called from the sensor ingest path so a change is recorded once, when it
// arrives, rather than recomputed on every page load.
//
// It writes nothing: RecordIntegritySnapshot stores the result together with
// the snapshot, so a failure leaves nothing behind and the retry sees the
// same two snapshots. For the same reason a lookup that fails is an error
// here, not an empty diff, which would lose the changes for good.
func (s *Server) diffIntegritySnapshot(ctx context.Context, agentID string, incoming []byte, cut *proto.IntegrityCut, madeWith *string) (store.IntegrityUpdate, error) {
	up := store.IntegrityUpdate{Cut: cut}
	prev, err := s.store.GetSensorData(ctx, agentID, string(proto.SensorIntegrity))
	if err != nil {
		return up, err
	}
	if prev == nil {
		return up, nil // first snapshot is the baseline, not a set of changes
	}
	var before, after []proto.IntegrityFile
	if json.Unmarshal(prev.Data, &before) != nil || json.Unmarshal(incoming, &after) != nil {
		return up, nil
	}

	// A list that was cut short says nothing about what is beyond its end: a
	// file is new only if the last one would have held it, and gone only if
	// this one would.
	cuts, err := s.store.IntegrityCuts(ctx, agentID)
	if err != nil {
		return up, err
	}
	lastCut := cuts[agentID]
	// The last list of an agent that did not say, and may have ended early.
	unsaid := lastCut == nil && cut != nil && len(before) >= proto.IntegrityLimit

	byPath := make(map[string]proto.IntegrityFile, len(before))
	for _, f := range before {
		byPath[f.Path] = f
	}
	seen := make(map[string]bool, len(after))

	// A deployment mustra ran recently explains a lot of change. Look it up
	// once for the whole diff rather than per file.
	because, expected, err := s.store.ActionExplainingChanges(ctx, agentID, time.Now().Add(-2*time.Hour))
	if err != nil {
		return up, err
	}

	now := time.Now()
	add := func(path, kind, what, was, nowValue string) {
		c := store.IntegrityChange{
			AgentID: agentID, Path: path, Kind: kind, What: what,
			Was: was, Now: nowValue, Expected: expected, Because: because,
		}
		// Labels: any that match tag the change; one marked expected
		// classifies it, unless a deployment already did.
		labels, exp, why := s.labelChange(ctx, agentID, path, kind, now)
		c.Labels = labels
		if exp && !c.Expected {
			c.Expected, c.Because = true, why
		}
		up.Changes = append(up.Changes, c)
	}

	// Roots that became watched since the last snapshot: what appears under
	// them is the baseline for that root, not a change. Without this, adding
	// a watchlist reports every file it covers as "added" on every endpoint.
	watch, err := s.changedWatchRoots(ctx, agentID, madeWith)
	if err != nil {
		return up, err
	}
	fresh, dropped := watch.fresh, watch.dropped
	// Every FreeBSD has this file, so a list that holds it for the first time
	// comes from an agent that was updated to watch these paths.
	if had := func(files []proto.IntegrityFile) bool {
		return slices.ContainsFunc(files, func(f proto.IntegrityFile) bool { return f.Path == proto.FreeBSDIntegrityPaths[0] })
	}; had(after) && !had(before) {
		fresh = append(slices.Clone(fresh), proto.FreeBSDIntegrityPaths...)
	}
	up.Baseline = watch.baseline
	opened, closed := followedSince(before, after), followedSince(after, before)
	for _, f := range after {
		seen[f.Path] = true
		old, existed := byPath[f.Path]
		if !existed {
			if underAnyRoot(f.Path, fresh) || underAnyRoot(f.Path, opened) || unsaid || !lastCut.Covers(f.Path) {
				continue
			}
			add(f.Path, "added", "file", "", f.Hash)
			continue
		}
		if watch.changed && old.SymlinkTarget != "" && f.SymlinkTarget != "" && isLinkMode(old.Mode) != isLinkMode(f.Mode) {
			// Links are followed now, or no longer: the link itself and what
			// it leads to have nothing to compare but where it points.
			old.Hash, old.Size, old.Mode, old.Owner, old.Group, old.Modified = f.Hash, f.Size, f.Mode, f.Owner, f.Group, f.Modified
		}
		// Each on its own: a replaced file that also became setuid is two
		// changes, and the second is the one to see.
		switch {
		case old.Hash != "" && f.Hash != "":
			if old.Hash != f.Hash {
				add(f.Path, "modified", "contents", old.Hash, f.Hash)
			}
		case old.Size != f.Size:
			// Files too large to hash still report size, which catches the
			// common case rather than reporting nothing at all.
			add(f.Path, "modified", "size", itoa(old.Size), itoa(f.Size))
		case old.Hash == "" && f.Hash == "" && f.Size > proto.IntegrityHashLimit && old.Modified != "" && f.Modified != "" && old.Modified != f.Modified:
			// Too large to hash and as long as before: the time it was last
			// written is all there is to tell that it was.
			add(f.Path, "modified", "modification time", old.Modified, f.Modified)
		case (old.Hash == "") != (f.Hash == "") && old.Modified != "" && f.Modified != "" && old.Modified != f.Modified:
			// It could not be read for one of the two, as when a program holds
			// it open. The hash before that is not kept, so this is the only
			// comparison that can tell of what was written meanwhile.
			add(f.Path, "modified", "modification time", old.Modified, f.Modified)
		}
		if old.Mode != f.Mode {
			add(f.Path, "modified", "permissions", old.Mode, f.Mode)
		}
		if old.Owner != f.Owner || old.Group != f.Group {
			add(f.Path, "modified", "ownership", old.Owner+":"+old.Group, f.Owner+":"+f.Group)
		}
		if old.SymlinkTarget != f.SymlinkTarget {
			add(f.Path, "modified", "symlink target", old.SymlinkTarget, f.SymlinkTarget)
		}
	}
	for _, f := range before {
		if !seen[f.Path] {
			if len(dropped) > 0 && underAnyRoot(f.Path, dropped) {
				continue // the watch ended; the file did not go anywhere
			}
			if underAnyRoot(f.Path, closed) || !cut.Covers(f.Path) {
				continue
			}
			add(f.Path, "removed", "file", f.Hash, "")
		}
	}
	return up, nil
}

// isLinkMode says whether a mode, as fs.FileMode prints it, is a link's.
func isLinkMode(mode string) bool { return strings.HasPrefix(mode, "L") }

// followedSince returns the watched folders that are the same link in both
// lists, and whose files only the second one holds: agents before 1.36.0 list
// the link alone, so those files are not new.
func followedSince(a, b []proto.IntegrityFile) []string {
	unread := map[string]proto.IntegrityFile{}
	var out []string
	for _, f := range b {
		if f.Followed {
			unread[f.Path] = f
		}
	}
	if len(unread) == 0 {
		return nil
	}
	for _, f := range a {
		if l, ok := unread[f.Path]; ok && !f.Followed && f.Mode == l.Mode && f.SymlinkTarget == l.SymlinkTarget {
			out = append(out, f.Path)
		}
	}
	return out
}

// storableCut bounds what an endpoint says about where its list ends. A path
// left out here is one the list does not cover, which reports less.
func storableCut(c *proto.IntegrityCut) *proto.IntegrityCut {
	if c == nil {
		return nil
	}
	clean := func(p string) string { return strings.ReplaceAll(p, "\x00", "") }
	out := &proto.IntegrityCut{Done: []string{}, Root: clean(safeTruncate(c.Root, 4096)), After: clean(safeTruncate(c.After, 4096)),
		Left: min(max(c.Left, 0), 1_000_000)}
	for _, d := range c.Done[:min(len(c.Done), 2000)] {
		if d != "" && len(d) <= 4096 {
			out.Done = append(out.Done, clean(d))
		}
	}
	return out
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
