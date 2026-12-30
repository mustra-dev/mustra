package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A fix can run for minutes. What somebody else did to the item meanwhile
// stays when the fix moves it to In progress.
func TestTriageFixKeepsEditsMadeWhileItRan(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermDeployManage, auth.PermFleetRead)
	a := h.agent("tri-slow-"+h.tag, "")
	pb := store.Playbook{ID: idgen.New("pb-"), Name: "slow " + h.tag, Steps: json.RawMessage(`[{"kind":"wait","wait_seconds":1}]`), Enabled: true}
	if err := h.st.UpsertPlaybook(h.ctx, pb, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.DeletePlaybook(context.Background(), pb.ID) })
	var created triageItemResponse
	h.call(h.s.handleCreateTriage, op, "POST", "/api/triage/items", `{"title":"disk full","agent_id":"`+a+`"}`, nil, &created)
	id := map[string]string{"id": created.Item.ID}
	h.during = func() {
		if code := h.call(h.s.handleUpdateTriage, op, "PUT", "/x", `{"assignee":"`+op.Username+`"}`, id, nil); code != 200 {
			t.Errorf("assigning during the run: %d", code)
		}
	}
	if code := h.call(h.s.handleTriageFix, op, "POST", "/x", `{"kind":"playbook","playbook_id":"`+pb.ID+`"}`, id, nil); code != 200 {
		t.Fatalf("fix: %d", code)
	}
	if it := h.item(created.Item.ID); it.Assignee != op.Username || it.Status != "in_progress" {
		t.Errorf("after the fix: assignee %q, status %s; want %q, in_progress", it.Assignee, it.Status, op.Username)
	}
}

// Items still open are listed however many were resolved since, and the
// answer says when it leaves some out.
func TestTriageQueueListsOpenItemsFirst(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermFleetRead)
	a := h.agent("tri-many-"+h.tag, "")
	var open triageItemResponse
	h.call(h.s.handleCreateTriage, op, "POST", "/api/triage/items", `{"title":"still open","agent_id":"`+a+`"}`, nil, &open)
	mdmTestExec(t, `INSERT INTO triage_items (id, source, title, status, agent_id, updated_at)
SELECT $1 || n, 'manual', 'done', 'resolved', $2, now() + interval '1 minute' FROM generate_series(1, 510) n`, "tri-many-"+h.tag+"-", a)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM triage_items WHERE agent_id = $1`, a) })
	var got struct {
		Items []store.TriageItem `json:"items"`
		Total int                `json:"total"`
	}
	h.call(h.s.handleListTriage, op, "GET", "/api/triage/items?agent_id="+a, "", nil, &got)
	if len(got.Items) != 500 || got.Items[0].ID != open.Item.ID || got.Total != 511 {
		first := ""
		if len(got.Items) > 0 {
			first = got.Items[0].Title
		}
		t.Errorf("%d items of %d, the first %q; want 500 of 511, the open one first", len(got.Items), got.Total, first)
	}
}

// An answer that ran into the length limit says so, and a tool call the
// limit cut through does not run without its arguments.
func TestAIAnswerCutByLengthSaysSo(t *testing.T) {
	text := map[string][2]string{ // whole, streamed
		aiAnthropic: {`{"content":[{"type":"text","text":"web-01 and"}],"stop_reason":"max_tokens"}`,
			events(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"web-01 and"}}`,
				`{"type":"message_delta","delta":{"stop_reason":"max_tokens"}}`, `{"type":"message_stop"}`)},
		aiOpenAI: {`{"choices":[{"message":{"content":"web-01 and"},"finish_reason":"length"}]}`,
			events(`{"choices":[{"delta":{"content":"web-01 and"}}]}`, `{"choices":[{"delta":{},"finish_reason":"length"}]}`, `[DONE]`)},
		aiGemini: {`{"candidates":[{"content":{"parts":[{"text":"web-01 and"}]},"finishReason":"MAX_TOKENS"}]}`,
			events(`{"candidates":[{"content":{"parts":[{"text":"web-01 and"}]},"finishReason":"MAX_TOKENS"}]}`)},
	}
	ask := func(c *aiClient) (aiChatResponse, int) {
		ran := 0
		out, err := aiConverse(context.Background(), c, "s", []aiMessage{{Role: "user", Text: "go"}}, aiTestTools,
			func(context.Context, aiToolCall) (string, bool) { ran++; return "{}", true })
		if err != nil {
			t.Fatal(err)
		}
		return out, ran
	}
	serve := func(t *testing.T, answer string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(answer, "data:") {
				sse(w, answer, 1000)
				return
			}
			_, _ = io.WriteString(w, answer)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	for provider, answers := range text {
		for i, answer := range answers {
			t.Run(fmt.Sprintf("%s/%d", provider, i), func(t *testing.T) {
				c := streamClient(provider, serve(t, answer), &strings.Builder{})
				if i == 0 {
					c.onText = nil
				}
				if out, _ := ask(c); out.Reply != "web-01 and" || !strings.Contains(out.Stopped, "4096") {
					t.Errorf("reply %q, stopped %q; want it called cut at 4096 tokens", out.Reply, out.Stopped)
				}
			})
		}
	}
	t.Run("bedrock", func(t *testing.T) {
		p := &aiPartial{onText: func(string) {}}
		fold := foldBedrock()
		for _, ev := range []string{`{"contentBlockDelta":{"contentBlockIndex":0,"delta":{"text":"web-01 and"}}}`, `{"messageStop":{"stopReason":"max_tokens"}}`} {
			if err := fold(p, []byte(ev)); err != nil {
				t.Fatal(err)
			}
		}
		if !p.reply().Cut {
			t.Error("a cut answer was taken for a whole one")
		}
	})
	t.Run("tool call", func(t *testing.T) {
		answer := events(`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"list_endpoints","arguments":"{\"os\":\"li"}}]}}]}`,
			`{"choices":[{"delta":{},"finish_reason":"length"}]}`, `[DONE]`)
		out, ran := ask(streamClient(aiOpenAI, serve(t, answer), &strings.Builder{}))
		if ran != 0 || out.Stopped == "" {
			t.Errorf("%d tools ran without their arguments, stopped %q", ran, out.Stopped)
		}
	})
}

// A request for approval stays filed when the provider then fails, so the
// answer has to name it: asking again would file another.
func TestAIProviderFailureKeepsWhatWasFiled(t *testing.T) {
	for tool, kept := range map[string]bool{"request_playbook_run": true, "list_endpoints": false} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n++; n > 1 {
				http.Error(w, `{"error":{"message":"overloaded"}}`, http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"tool_calls":[{"id":"c","function":{"name":"`+tool+`","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
		}))
		c := &aiClient{provider: aiOpenAI, baseURL: srv.URL, model: "m", apiKey: aiTestKey, http: http.DefaultClient}
		out, err := aiConverse(context.Background(), c, "s", []aiMessage{{Role: "user", Text: "go"}}, aiTestTools,
			func(context.Context, aiToolCall) (string, bool) { return "{}", true })
		srv.Close()
		if kept && (err != nil || len(out.ToolCalls) != 1 || !strings.Contains(out.Stopped, "overloaded")) {
			t.Errorf("%s: %+v, %v; want the filed request and why it stopped", tool, out, err)
		}
		if !kept && err == nil {
			t.Errorf("%s: no error", tool)
		}
	}
}

// What queued up while the receiver was away goes out in requests it accepts.
func TestTelemetryBacklogIsSentInParts(t *testing.T) {
	h := newTriageHarness(t)
	const limit = 4 << 20
	var mu sync.Mutex
	got, refused := map[string]bool{}, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if n, err := snappy.DecodedLen(raw); err != nil || n > limit {
			refused++
			http.Error(w, "decoded message too large", http.StatusRequestEntityTooLarge)
			return
		}
		body, _ := snappy.Decode(nil, raw)
		for i := range 60 {
			if name := fmt.Sprintf("batch_%d_", i); strings.Contains(string(body), name) {
				got[name] = true
			}
		}
	}))
	defer srv.Close()
	t.Setenv("MUSTRA_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")
	before, _ := h.st.GetSetting(h.ctx, settingTelemetry)
	t.Cleanup(func() { _ = h.st.SetSetting(context.Background(), settingTelemetry, before, "test") })
	set, _ := json.Marshal(telemetrySettings{Metrics: telemetryMetricsSettings{Enabled: true, IntervalSeconds: 15}, RemoteWrite: telemetryRemoteWrite{Enabled: true, URL: srv.URL}})
	if err := h.st.SetSetting(h.ctx, settingTelemetry, string(set), "test"); err != nil {
		t.Fatal(err)
	}
	agent := h.agent("tel-"+h.tag, "")
	h.s.telemetry = newTelemetryHub()
	for i := range 60 {
		b := proto.MetricsBatch{AgentID: agent, Timestamp: time.Now()}
		f := proto.MetricFamily{Name: fmt.Sprintf("batch_%d_", i), Type: "gauge", Labels: []string{"unit"}}
		for n := range 1000 {
			f.Samples = append(f.Samples, proto.MetricSample{Values: []string{fmt.Sprintf("a-rather-long-unit-name-%d.service", n)}, Value: 1})
		}
		b.Families = append(b.Families, f)
		h.s.telemetry.queue = append(h.s.telemetry.queue, telemetryEntry{AgentID: agent, Received: time.Now(), Batch: b})
	}
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() { h.s.telemetrySendLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	var st telemetryStats
	for range 100 {
		time.Sleep(50 * time.Millisecond)
		_, st = h.s.telemetryStatus(h.ctx)
		if st.BatchesSent+st.BatchesDropped >= 60 {
			break
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 60 || refused != 0 || st.BatchesSent != 60 || st.BatchesDropped != 0 {
		t.Errorf("%d of 60 batches arrived, %d requests refused, sent %d, dropped %d", len(got), refused, st.BatchesSent, st.BatchesDropped)
	}
}

// Only endpoints that still exist and still report count as reporting.
func TestTelemetryStatusListsWhatReports(t *testing.T) {
	h := newTriageHarness(t)
	h.s.telemetry = newTelemetryHub()
	here, quiet := h.agent("tel-here-"+h.tag, ""), h.agent("tel-quiet-"+h.tag, "")
	h.s.telemetry.latest = map[string]telemetryEntry{
		here:                {AgentID: here, Received: time.Now()},
		quiet:               {AgentID: quiet, Received: time.Now().Add(-3 * time.Hour)},
		"agt-gone-" + h.tag: {AgentID: "agt-gone-" + h.tag, Received: time.Now()},
	}
	rows, _ := h.s.telemetryStatus(h.ctx)
	if len(rows) != 1 || rows[0].AgentID != here {
		t.Errorf("rows %+v, want only %s", rows, here)
	}
}

// A guest that moved to another Proxmox node while its old node is down is
// one guest, rated by the node that runs it now.
func TestBackupStatusOfGuestMovedOffADownNode(t *testing.T) {
	h := newTriageHarness(t)
	down, up := h.agent("pve-down-"+h.tag, ""), h.agent("pve-up-"+h.tag, "")
	report := func(agent, node string, at time.Time, vmid int, mac string, last time.Duration) {
		raw, _ := json.Marshal([]proto.BackupGuest{{VMID: vmid, Name: "web", Type: "qemu", Node: node, MACs: []string{mac}, Covered: true,
			LastBackup: time.Now().Add(-last).UTC().Format(time.RFC3339)}})
		if err := h.st.UpsertSensorData(h.ctx, agent, string(proto.SensorBackups), at, raw); err != nil {
			t.Fatal(err)
		}
	}
	heard := func(agent string, ago string) {
		mdmTestExec(t, `UPDATE agents SET last_heartbeat = now() - $2::text::interval WHERE agent_id = $1`, agent, ago)
	}
	mine := func() (out []backupStatus) {
		list, err := h.s.backupStatuses(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range list {
			if b.HostAgentID == down || b.HostAgentID == up {
				out = append(out, b)
			}
		}
		return out
	}
	vmid, mac := 90417, "bc:24:11:00:"+h.tag[:2]+":"+h.tag[2:4]
	report(down, "n1", time.Now().Add(-60*time.Hour), vmid, mac, 62*time.Hour)
	report(up, "n2", time.Now(), vmid, mac, 5*time.Hour)
	heard(down, "60 hours")
	heard(up, "1 second")
	if got := mine(); len(got) != 1 || got[0].HostAgentID != up || got[0].State != "ok" {
		t.Errorf("a guest that moved off a down node: %+v; want it once, on n2, ok", got)
	}
	// Another cluster's guest with the same number is another guest.
	report(up, "n2", time.Now(), vmid, "bc:24:11:ff:ff:fe", 5*time.Hour)
	if got := mine(); len(got) != 2 {
		t.Errorf("two guests with one number: %+v", got)
	}
	// While both nodes report, nothing is left out.
	report(up, "n2", time.Now(), vmid, mac, 5*time.Hour)
	heard(down, "1 second")
	if got := mine(); len(got) != 2 {
		t.Errorf("both nodes up: %+v", got)
	}
}
