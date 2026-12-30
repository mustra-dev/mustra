package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestHuntChangesNeedRightsOverTheEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const put, del = "PUT /api/hunt/rule-schedules/{id}", "DELETE /api/hunt/rule-schedules/{id}"
	schedule := func(y store.YaraSchedule) string {
		y.ID, y.Name, y.Paths, y.Kind, y.TimeOfDay, y.CreatedBy = idgen.New("ysch-"), "rights", []string{"/tmp"}, "daily", "03:00", f.requester.Username
		y.RuleIDs, y.Exclude = []string{}, []string{}
		y.AgentIDs, y.GroupIDs = append([]string{}, y.AgentIDs...), append([]string{}, y.GroupIDs...)
		_, err := f.st.CreateYaraSchedule(f.ctx, y)
		f.must(err)
		f.after(func(ctx context.Context) { _, _ = f.st.DeleteYaraSchedule(ctx, y.ID) })
		return y.ID
	}
	body := `{"name":"mine","paths":["/tmp"],"kind":"daily","time_of_day":"04:00","agent_ids":["` + f.mine + `"]}`
	for what, y := range map[string]store.YaraSchedule{
		"an endpoint's": {AgentIDs: []string{f.other}}, "a group's": {GroupIDs: []string{f.bothGroup}}, "the fleet's": {AllEndpoints: true},
	} {
		id := schedule(y)
		f.refused(what, put, body, "id", id)
		f.refused(what, del, "", "id", id)
	}
	own := schedule(store.YaraSchedule{AgentIDs: []string{f.mine}})
	f.allowed("mine", put, body, "id", own)
	f.allowed("mine", del, "", "id", own)

	// Two kinds of rule run on every endpoint by themselves: saving one takes
	// rights over the fleet, and so does turning it off.
	const putRule, delRule = "PUT /api/hunt/rules/{id}", "DELETE /api/hunt/rules/{id}"
	onChange, plain := f.yaraRule(), f.yaraRule()
	onChange.ScanOnChange = true
	_, err := f.st.UpdateDetectionRule(f.ctx, onChange)
	f.must(err)
	title := "rights " + f.host
	sigmaText := "title: " + title + "\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 4625\n  condition: s\n"
	logRule, _, err := f.st.SaveDetectionRule(f.ctx, store.DetectionRule{ID: idgen.New("drule-"), Kind: "sigma", Name: title,
		Source: sigmaText, Logsource: "windows/security", Severity: "warning", Tags: []string{}, Enabled: true})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteDetectionRule(ctx, logRule.ID) })
	source := func(r store.DetectionRule) string {
		raw, _ := json.Marshal(map[string]any{"source": r.Source, "enabled": false})
		return string(raw)
	}
	f.refused("a rule that scans on change", putRule, source(onChange), "id", onChange.ID)
	f.refused("a rule that scans on change", delRule, "", "id", onChange.ID)
	other := `{"source":"title: ` + title + `\nlogsource:\n  category: file_event\ndetection:\n  s:\n    TargetFilename|contains: ` + title + `\n  condition: s\n"}`
	f.refused("a rule read on endpoints' logs", putRule, other, "id", logRule.ID)
	f.refused("a rule read on endpoints' logs", delRule, "", "id", logRule.ID)
	f.allowed("a rule that reaches no endpoint", putRule, source(plain), "id", plain.ID)
	f.allowed("a rule that reaches no endpoint", delRule, "", "id", plain.ID)
}

func TestAcknowledgingNeedsRightsOverTheEndpoint(t *testing.T) {
	f := newRightsFixture(t)
	ioc, err := f.st.UpsertIOC(f.ctx, store.IOC{ID: idgen.New("ioc-"), Name: "rights", Kind: "domain", Value: f.host + ".invalid", Severity: "warning", Enabled: true, CreatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteIOC(ctx, ioc.ID) })
	sig := store.Signal{ID: idgen.New("sig-"), Name: "rights " + f.host, Severity: "warning", Expression: `process.name is "x"`, Objects: []string{}, Enabled: true, CreatedBy: "test"}
	f.must(f.st.UpsertSignal(f.ctx, sig))
	f.after(func(ctx context.Context) { _, _ = f.st.DeleteSignal(ctx, sig.ID) })
	rule := f.yaraRule()

	for _, c := range []struct {
		pattern string
		find    func(agent string) string
	}{
		{"POST /api/hunt/findings/{id}/ack", func(agent string) string {
			id := idgen.New("iocf-")
			_, err := f.st.RecordIOCFinding(f.ctx, store.IOCFinding{ID: id, IOCID: ioc.ID, AgentID: agent, MatchedValue: "x"})
			f.must(err)
			return id
		}},
		{"POST /api/hunt/signal-findings/{id}/ack", func(agent string) string {
			id := idgen.New("sigf-")
			_, err := f.st.RecordSignalFinding(f.ctx, store.SignalFinding{ID: id, SignalID: sig.ID, AgentID: agent, Kind: "process"})
			f.must(err)
			return id
		}},
		{"POST /api/hunt/rule-findings/{id}/ack", func(agent string) string {
			id := idgen.New("rfnd-")
			_, err := f.st.RecordRuleFinding(f.ctx, store.RuleFinding{ID: id, RuleID: rule.ID, AgentID: agent, MatchedValue: "x"})
			f.must(err)
			return id
		}},
		{"POST /api/integrity/changes/{id}/ack", func(agent string) string {
			at := time.Now().UTC()
			_, err := f.st.RecordIntegritySnapshot(f.ctx, agent, at, at, []byte(`{}`), store.IntegrityUpdate{
				Changes: []store.IntegrityChange{{Path: "/etc/" + agent, Kind: "modified"}}})
			f.must(err)
			rows, err := f.st.ListIntegrityChanges(f.ctx, 1)
			f.must(err)
			return rows[0].ID
		}},
	} {
		f.refused("theirs", c.pattern, "", "id", c.find(f.other))
		f.allowed("mine", c.pattern, "", "id", c.find(f.mine))
	}
}

func TestIntegrityMonitorChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const post, put, del = "POST /api/integrity/monitors", "PUT /api/integrity/monitors/{id}", "DELETE /api/integrity/monitors/{id}"
	const putList, delList = "PUT /api/watchlists/{id}", "DELETE /api/watchlists/{id}"
	watchlist := func() string {
		w := store.Watchlist{ID: idgen.New("wl-"), Name: "rights " + idgen.New(""), Paths: []string{"/etc/hosts"}, RegistryKeys: []string{}, CreatedBy: "test"}
		f.must(f.st.UpsertWatchlist(f.ctx, w))
		f.after(func(ctx context.Context) { _ = f.st.DeleteWatchlist(ctx, w.ID) })
		return w.ID
	}
	monitor := func(list, group string) string {
		m := store.IntegrityMonitor{ID: idgen.New("mon-"), Name: "rights " + idgen.New(""), WatchlistID: list, GroupIDs: []string{group}, Enabled: true, CreatedBy: "test"}
		f.must(f.st.UpsertIntegrityMonitor(f.ctx, m))
		f.after(func(ctx context.Context) { _ = f.st.DeleteIntegrityMonitor(ctx, m.ID) })
		return m.ID
	}
	theirList, ownList, unused := watchlist(), watchlist(), watchlist()
	theirs, own := monitor(theirList, f.bothGroup), monitor(ownList, f.mineGroup)
	body := func(group string) string {
		return `{"name":"rights ` + idgen.New("") + `","watchlist_id":"` + ownList + `","group_ids":["` + group + `"],"enabled":true}`
	}
	list := func() string { return `{"name":"rights ` + idgen.New("") + `","paths":["/etc/passwd"]}` }
	f.refused("a monitor for them", post, body(f.bothGroup))
	f.refused("take their monitor over", put, body(f.mineGroup), "id", theirs)
	f.refused("point mine at them", put, body(f.bothGroup), "id", own)
	f.refused("delete theirs", del, "", "id", theirs)
	f.refused("change what they watch", putList, list(), "id", theirList)
	f.refused("delete what they watch", delList, "", "id", theirList)

	f.allowed("a monitor for mine", post, body(f.mineGroup))
	f.allowed("change what mine watch", putList, list(), "id", ownList)
	f.allowed("change an unused list", putList, list(), "id", unused)
	f.allowed("edit mine", put, body(f.mineGroup), "id", own)
	f.allowed("delete mine", del, "", "id", own)
	f.allowed("delete an unused list", delList, "", "id", unused)
}

func TestSurveyAndJobChangesNeedRightsOverTheEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	survey := func(agents ...string) string {
		n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: "rights", AgentIDs: agents, Subnets: []string{"192.0.2.0/24"}, AllowOffLink: true, Protocols: []string{"ipp"},
			PacketsPerSecond: 20, Concurrency: 8, TimeoutMillis: 1500, BudgetSeconds: 900, CreatedBy: "test"}
		f.must(f.st.SaveNetworkSurvey(f.ctx, n))
		f.after(func(ctx context.Context) { _, _ = f.st.DeleteNetworkSurvey(ctx, n.ID) })
		return n.ID
	}
	const put, del, cancel = "PUT /api/discover/surveys/{id}", "DELETE /api/discover/surveys/{id}", "POST /api/deploy/jobs/{job}/cancel"
	body := `{"name":"mine","agent_ids":["` + f.mine + `"],"subnets":["192.0.2.0/24"],"allow_off_link":true,"protocols":["ipp"]}`
	theirs, own := survey(f.mine, f.other), survey(f.mine)
	f.refused("take their survey over", put, body, "id", theirs)
	f.refused("delete their survey", del, "", "id", theirs)
	f.allowed("edit mine", put, body, "id", own)
	f.allowed("delete mine", del, "", "id", own)

	pkg := idgen.New("sw-")
	_, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: pkg, Kind: store.KindSoftware, Name: pkg, Enabled: true,
		Commands: map[string]store.SoftwareOps{}, Source: "manual", CreatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteSoftwarePackage(ctx, pkg) })
	rev, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkg, Label: "1", CreatedBy: "test"})
	f.must(err)
	job := func(agent string) string {
		id := idgen.New("job-")
		f.must(f.st.CreateDeployJob(f.ctx, proto.DeployJob{ID: id, AgentID: agent, PackageID: pkg, RevisionID: rev.ID, Operation: "install",
			ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}))
		f.after(func(context.Context) { f.sql(`DELETE FROM deploy_jobs WHERE id = $1`, id) })
		return id
	}
	f.refused("cancel their job", cancel, `{"force":true}`, "job", job(f.other))
	f.allowed("cancel mine", cancel, `{}`, "job", job(f.mine))
}
