package server

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestMDMPolicyDeadline(t *testing.T) {
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for name, c := range map[string]struct {
		days              int
		weekdays          []int
		zone              *time.Location
		since, now        string
		counted, deadline string
	}{
		// 2027-01-04 is a Monday; 20:00Z is noon in Los Angeles.
		"later that day":              {14, nil, la, "2027-01-04T20:00:00Z", "2027-01-04T20:00:00Z", "2027-01-18T18:00:00", "2027-01-18T18:00:00"},
		"past the time of day":        {14, nil, la, "2027-01-05T03:00:00Z", "2027-01-05T03:00:00Z", "2027-01-19T18:00:00", "2027-01-19T18:00:00"},
		"exactly at it":               {14, nil, la, "2027-01-05T02:00:00Z", "2027-01-05T02:00:00Z", "2027-01-18T18:00:00", "2027-01-18T18:00:00"},
		"the next allowed weekday":    {14, []int{0}, la, "2027-01-04T20:00:00Z", "2027-01-04T20:00:00Z", "2027-01-24T18:00:00", "2027-01-24T18:00:00"},
		"over the change of clocks":   {10, nil, la, "2027-03-10T20:00:00Z", "2027-03-10T20:00:00Z", "2027-03-20T18:00:00", "2027-03-20T18:00:00"},
		"worked out late":             {14, nil, la, "2026-12-01T20:00:00Z", "2027-01-04T20:00:00Z", "2026-12-15T18:00:00", "2027-01-07T18:00:00"},
		"late, on an allowed weekday": {14, []int{1}, la, "2026-12-01T20:00:00Z", "2027-01-04T20:00:00Z", "2026-12-21T18:00:00", "2027-01-11T18:00:00"},
		"late, with fewer days":       {1, nil, la, "2026-12-01T20:00:00Z", "2027-01-04T20:00:00Z", "2026-12-02T18:00:00", "2027-01-05T18:00:00"},
		// 20:00Z is 10:00 the next day where the clock is furthest ahead.
		"no time zone": {14, nil, nil, "2027-01-04T20:00:00Z", "2027-01-04T20:00:00Z", "2027-01-19T18:00:00", "2027-01-19T18:00:00"},
	} {
		p := store.MDMUpdatePolicy{Days: c.days, TimeOfDay: "18:00", Weekdays: c.weekdays}
		counted, deadline := mdmPolicyDeadline(p, at(c.since), at(c.now), c.zone)
		if counted != c.counted || deadline != c.deadline {
			t.Errorf("%s: %s, %s, want %s, %s", name, counted, deadline, c.counted, c.deadline)
		}
	}
	// The longest one stays within what a deadline may be, whatever the zone.
	now := at("2027-01-04T20:00:00Z")
	_, last := mdmPolicyDeadline(store.MDMUpdatePolicy{Days: mdmPolicyDaysMax, TimeOfDay: "00:00", Weekdays: []int{3}}, now, now, nil)
	if err := mdmCheckDeadline(last, time.FixedZone("", -12*3600), now); err != nil {
		t.Error(last, err)
	}
}

func TestMDMUpdatePolicyRequestChecks(t *testing.T) {
	ok := func() mdmUpdatePolicyRequest {
		return mdmUpdatePolicyRequest{Name: " Office ", GroupIDs: []string{"g", "g", " "}, Days: 14, TimeOfDay: "9:05", Weekdays: []int{4, 1, 4}}
	}
	p, err := ok().policy()
	if err != nil || p.Name != "Office" || len(p.GroupIDs) != 1 || p.TimeOfDay != "09:05" || len(p.Weekdays) != 2 || p.Weekdays[0] != 1 || p.Enabled {
		t.Fatalf("%+v %v", p, err)
	}
	for name, change := range map[string]func(*mdmUpdatePolicyRequest){
		"no name":      func(q *mdmUpdatePolicyRequest) { q.Name = " " },
		"no group":     func(q *mdmUpdatePolicyRequest) { q.GroupIDs = nil },
		"blank group":  func(q *mdmUpdatePolicyRequest) { q.GroupIDs = []string{" "} },
		"no days":      func(q *mdmUpdatePolicyRequest) { q.Days = 0 },
		"too many":     func(q *mdmUpdatePolicyRequest) { q.Days = 61 },
		"bad time":     func(q *mdmUpdatePolicyRequest) { q.TimeOfDay = "25:00" },
		"bad weekday":  func(q *mdmUpdatePolicyRequest) { q.Weekdays = []int{7} },
		"negative day": func(q *mdmUpdatePolicyRequest) { q.Weekdays = []int{-1} },
		"plain http":   func(q *mdmUpdatePolicyRequest) { q.DetailsURL = "http://example.com" },
		"a script":     func(q *mdmUpdatePolicyRequest) { q.DetailsURL = "javascript:alert(1)" },
	} {
		q := ok()
		change(&q)
		if _, err := q.policy(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
