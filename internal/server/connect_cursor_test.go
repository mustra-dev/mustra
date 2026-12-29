package server

import (
	"testing"
	"time"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A row started later in the same second as the cursor is exported, even
// when its stamp is longer than the cursor's: as strings, "14.5Z" sorts
// before "14Z" and "14.123Z" before "14.12Z" (#109).
func TestExportCursorTakesLaterRowInSameSecond(t *testing.T) {
	for _, c := range []struct{ cursor, row string }{
		{"2026-10-20T10:00:14Z", "2026-10-20T10:00:14.5Z"},
		{"2026-10-20T10:00:14.12Z", "2026-10-20T10:00:14.123Z"},
	} {
		cur := newExportCursor(c.cursor, nil)
		if !cur.take("run-x", at(t, c.row)) {
			t.Errorf("cursor %s skipped the later row %s", c.cursor, c.row)
		}
	}
}

// A row at or before the cursor was exported by an earlier run.
func TestExportCursorSkipsExportedRows(t *testing.T) {
	cur := newExportCursor("2026-10-20T10:00:14.5Z", nil)
	for _, row := range []string{"2026-10-20T10:00:14.5Z", "2026-10-20T10:00:14Z", "2026-10-20T10:00:13.9Z"} {
		if cur.take("run-x", at(t, row)) {
			t.Errorf("cursor 14.5Z took %s again", row)
		}
	}
}

// The cursor advances to the latest row taken, whatever order the rows
// come in, and never back to an earlier one.
func TestExportCursorAdvancesToLatestRow(t *testing.T) {
	cur := newExportCursor("2026-10-20T10:00:13Z", nil)
	for _, row := range []string{"2026-10-20T10:00:14.5Z", "2026-10-20T10:00:14Z"} {
		cur.take("run-x", at(t, row))
	}
	if got := cur.String(); got != "2026-10-20T10:00:14.5Z" {
		t.Errorf("cursor %s, want 2026-10-20T10:00:14.5Z", got)
	}
}

// A run with nothing new keeps the stored cursor where it was.
func TestExportCursorWithNothingNewIsUnchanged(t *testing.T) {
	cur := newExportCursor("2026-10-20T10:00:14.120Z", nil)
	cur.take("run-x", at(t, "2026-10-20T10:00:14Z"))
	if got := at(t, cur.String()); !got.Equal(at(t, "2026-10-20T10:00:14.12Z")) {
		t.Errorf("cursor %s, want the stored one", got)
	}
	if got := newExportCursor("", nil).String(); got != "" {
		t.Errorf("an empty cursor became %q", got)
	}
}

// An export that has never run takes every row.
func TestExportCursorEmptyTakesEverything(t *testing.T) {
	cur := newExportCursor("", nil)
	if !cur.take("run-x", at(t, "2001-01-01T00:00:00Z")) {
		t.Error("an empty cursor skipped a row")
	}
	if got := cur.String(); got != "2001-01-01T00:00:00Z" {
		t.Errorf("cursor %s, want the row's start", got)
	}
}

// A row that starts at the cursor's instant, or just before it, but
// commits after the run that set the cursor is exported by the next run,
// and by that one only.
func TestExportCursorTakesLateCommitOnce(t *testing.T) {
	first := newExportCursor("", nil)
	first.take("run-a", at(t, "2026-10-20T10:00:14Z"))
	stored, seen := first.String(), first.seen()

	rows := []struct {
		id, at string
		want   bool
	}{
		{"run-a", "2026-10-20T10:00:14Z", false},   // sent already
		{"run-b", "2026-10-20T10:00:14Z", true},    // same instant, committed late
		{"run-c", "2026-10-20T10:00:13.5Z", true},  // stamped earlier, committed late
		{"run-old", "2026-10-20T09:58:00Z", false}, // too old for its ID to be kept
	}
	for pass, wantLate := range []bool{true, false} {
		cur := newExportCursor(stored, seen)
		for _, r := range rows {
			if got, want := cur.take(r.id, at(t, r.at)), r.want && wantLate; got != want {
				t.Errorf("pass %d: take %s = %v, want %v", pass, r.id, got, want)
			}
		}
		if cur.String() != stored {
			t.Errorf("pass %d: cursor moved to %s", pass, cur.String())
		}
		stored, seen = cur.String(), cur.seen()
	}
}

// A cursor stored before IDs were kept cannot tell a late row from one it
// sent, so nothing behind it is sent again, and the next run can tell.
func TestExportCursorWithoutIDsResendsNothing(t *testing.T) {
	cur := newExportCursor("2026-10-20T10:00:14Z", nil)
	if cur.take("run-a", at(t, "2026-10-20T10:00:14Z")) {
		t.Error("resent a row the old cursor covered")
	}
	next := newExportCursor(cur.String(), cur.seen())
	if next.take("run-a", at(t, "2026-10-20T10:00:14Z")) {
		t.Error("the next run resent it")
	}
	if !next.take("run-b", at(t, "2026-10-20T10:00:14Z")) {
		t.Error("the next run missed a late row")
	}
}
