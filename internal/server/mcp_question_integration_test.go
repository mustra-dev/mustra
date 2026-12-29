package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

func TestMCPAskQuestion(t *testing.T) {
	f := newMCPFixture(t)
	other := idgen.New("mcpq-")
	if err := f.st.UpsertOnRegister(f.ctx, "agt-"+other, proto.AgentInfo{Hostname: other, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteAgent(t.Context(), "agt-"+other) })
	raw, _ := json.Marshal([]map[string]any{{"pid": 1, "name": f.host + "-a"}, {"pid": 2, "name": f.host + "-b"}, {"pid": 3, "name": f.host + "-b"}})
	if err := f.st.UpsertSensorData(f.ctx, f.agent, string(proto.SensorProcesses), time.Now(), raw); err != nil {
		t.Fatal(err)
	}
	ctx := mcpTokenCtx(auth.PermFleetRead)
	ask := func(args string) mcpQuestionAnswer {
		t.Helper()
		res := f.call(ctx, "ask_question", args)
		var ans mcpQuestionAnswer
		if err := json.Unmarshal([]byte(toolText(res)), &ans); err != nil || res["isError"] == true {
			t.Fatalf("%s: %s", args, toolText(res))
		}
		return ans
	}
	refused := func(args, want string) {
		t.Helper()
		if res := f.call(ctx, "ask_question", args); res["isError"] != true || !strings.Contains(toolText(res), want) {
			t.Errorf("%s: want a refusal naming %q, got %s", args, want, toolText(res))
		}
	}
	mine := `"where":[{"field":"hostname","op":"equals","value":"` + f.host + `"}]`

	one := ask(`{"get":["processes.name"],` + mine + `}`)
	if one.Matched != 1 || len(one.Rows) != 2 || one.Rows[0].Count != 1 || one.Rows[0].Hostname != "" || one.Live != nil {
		t.Errorf("one field is not tallied: %+v", one)
	}
	two := ask(`{"get":["hostname","os"],` + mine + `}`)
	if len(two.Rows) != 1 || two.Rows[0].Hostname != f.host || strings.Join(two.Rows[0].Values, ",") != f.host+",linux" {
		t.Errorf("two fields are not listed per endpoint: %+v", two)
	}
	if cut := ask(`{"get":["processes.name"],"limit":1,` + mine + `}`); len(cut.Rows) != 1 || !cut.Truncated || cut.TotalRows != 2 {
		t.Errorf("limit: %+v", cut)
	}
	either := `{"get":["hostname","os"],"match_any":true,"where":[{"field":"hostname","op":"equals","value":"` + f.host + `"},{"field":"hostname","op":"equals","value":"` + other + `"}]}`
	if ans := ask(either); ans.Matched != 2 {
		t.Errorf("match_any matched %d", ans.Matched)
	}
	if ans := ask(strings.Replace(either, "true", "false", 1)); ans.Matched != 0 {
		t.Errorf("both conditions matched %d", ans.Matched)
	}

	refused(`{"get":["no_such_field"]}`, "no_such_field")
	refused(`{"get":["processes.nam"]}`, "choose from processes.name")
	refused(`{"get":["hostname"],"where":[{"field":"processes.nam","op":"exists"}]}`, "processes.nam")
	refused(`{"get":["hostname"],"where":[{"field":"processes","op":"same_row","value":"[]"}]}`, "same_row")
	refused(`{"get":[]}`, "1 to 8")
	refused(`{"get":["hostname"],"group":"all"}`, "")

	// A live question that reads nothing live asks no endpoint, so it does
	// not count either.
	for range mcpLivePerMinute + 2 {
		ask(`{"get":["hostname"],"live":true,` + mine + `}`)
	}
	caller := mcpCaller(ctx)
	for range mcpLivePerMinute {
		if wait := f.s.mcpCalls.take("live "+caller, mcpLivePerMinute, time.Now()); wait > 0 {
			t.Fatal("cached questions used up the live ones")
		}
	}
	refused(`{"get":["processes.name"],"live":true,`+mine+`}`, "no endpoint was asked")
	ask(`{"get":["processes.name"],` + mine + `}`)
}
