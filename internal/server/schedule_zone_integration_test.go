package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Every kind of schedule takes a time zone the same way: kept, used for
// the next run, UTC when a time of day comes without one, and refused when
// nobody knows it.
func TestSchedulesHaveATimeZone(t *testing.T) {
	f := newLeftOutFixture(t)
	pkg := f.pkg()
	type saved struct {
		ID        string     `json:"id"`
		TimeOfDay string     `json:"time_of_day"`
		Timezone  string     `json:"timezone"`
		NextRunAt *time.Time `json:"next_run_at"`
	}
	for path, kind := range map[string]struct{ body, cadence string }{
		"/api/patches/schedules": {`"target_agents":["` + f.agent + `"]`, `"kind":"daily"`},
		"/api/schedules":         {`"package_id":"` + pkg + `","operation":"install","agent_ids":["` + f.agent + `"]`, `"kind":"daily"`},
		"/api/playbooks": {`"group_id":"` + f.group + `","steps":[{"name":"one","kind":"package","package_id":"` + pkg + `","operation":"install"}]`,
			`"schedule_kind":"daily"`},
		"/api/reports":             {`"sections":[{"title":"one","source":"endpoints"}]`, `"schedule_kind":"daily"`},
		"/api/hunt/rule-schedules": {`"paths":["/tmp"],"agent_ids":["` + f.agent + `"]`, `"kind":"daily"`},
	} {
		t.Run(strings.TrimPrefix(path, "/api/"), func(t *testing.T) {
			f := *f
			f.t = t
			read := func(raw []byte) saved {
				t.Helper()
				var out saved
				var wrapped struct {
					Playbook *saved `json:"playbook"`
					Report   *saved `json:"report"`
				}
				if err := json.Unmarshal(raw, &out); err != nil {
					t.Fatal(err)
				}
				if _ = json.Unmarshal(raw, &wrapped); wrapped.Playbook != nil {
					out = *wrapped.Playbook
				} else if wrapped.Report != nil {
					out = *wrapped.Report
				}
				return out
			}
			check := func(what string, got saved, clock, zone string) {
				t.Helper()
				if got.TimeOfDay != clock || got.Timezone != zone || got.NextRunAt == nil {
					t.Fatalf("%s: %+v, want %s %s", what, got, clock, zone)
				}
				loc, _ := time.LoadLocation(zone)
				if at := got.NextRunAt.In(loc).Format("15:04"); at != clock {
					t.Errorf("%s: next run at %s in %s, want %s", what, at, zone, clock)
				}
			}
			post := func(extra string) []byte {
				t.Helper()
				rec := f.call(f.root, "POST", path, `{"name":"zone `+f.tag+`",`+kind.body+`,`+kind.cadence+extra+`}`)
				if rec.Code != 200 {
					t.Fatalf("create with %s: %d %s", extra, rec.Code, rec.Body)
				}
				id := idIn(rec.Body.Bytes())
				t.Cleanup(func() { f.call(f.root, "DELETE", path+"/"+id, "") })
				return rec.Body.Bytes()
			}
			put := func(id, body string) saved {
				t.Helper()
				if path == "/api/reports" { // an update names it and its sections
					body = `{"name":"zone ` + f.tag + `",` + kind.body + `,` + strings.Replace(body[1:], `"name"`, `"description"`, 1)
				}
				rec := f.call(f.root, "PUT", path+"/"+id, body)
				if rec.Code != 200 {
					t.Fatalf("update with %s: %d %s", body, rec.Code, rec.Body)
				}
				return read(rec.Body.Bytes())
			}
			check("no zone", read(post(`,"time_of_day":"21:15"`)), "21:15", "UTC")
			s := read(post(`,"time_of_day":"21:15","timezone":"Asia/Kolkata"`))
			check("a zone", s, "21:15", "Asia/Kolkata")

			renamed := put(s.ID, `{"name":"renamed `+f.tag+`"}`)
			check("renamed", renamed, "21:15", "Asia/Kolkata")
			if !renamed.NextRunAt.Equal(*s.NextRunAt) {
				t.Errorf("renaming moved the next run from %v to %v", s.NextRunAt, renamed.NextRunAt)
			}
			check("only the zone", put(s.ID, `{"timezone":"America/New_York"}`), "21:15", "America/New_York")
			check("a time without a zone", put(s.ID, `{"time_of_day":"21:15"}`), "21:15", "UTC")

			for _, zone := range []string{"Mars/Olympus", "Local", "../../etc/passwd"} {
				rec := f.call(f.root, "POST", path, fmt.Sprintf(`{"name":"bad",%s,%s,"time_of_day":"21:15","timezone":%q}`, kind.body, kind.cadence, zone))
				if rec.Code != 400 || !strings.Contains(rec.Body.String(), "time zone") {
					t.Errorf("zone %q: %d %s", zone, rec.Code, rec.Body)
				}
			}
		})
	}
}
