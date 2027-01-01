package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestSavedQuestionRefusesAMistypedField(t *testing.T) {
	f := newMCPFixture(t)
	if err := f.st.UpsertSensorData(f.ctx, f.agent, "services", time.Now(), []byte(`[{"name":"sshd","own_property":"x"}]`)); err != nil {
		t.Fatal(err)
	}
	name := idgen.New("typo-")
	save := func(rest string) (int, string) {
		w := callSaveUser(f.s.handleSaveQuestion, f.requester, "POST", "/x", `{"name":"`+name+`",`+rest+`}`)
		if w.Code == http.StatusOK {
			id := idOf(t, w)
			t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), id) })
		}
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	for rest, field := range map[string]string{
		`"get":["hostnme"]`:       "hostnme",
		`"get":["servces.name"]`:  "servces.name",
		`"get":["services.nmae"]`: "services.nmae",
		`"get":["hostname"],"where":[{"field":"os_nme","op":"equals","value":"x"}]`:                                                                                            "os_nme",
		`"get":["hostname"],"where":[{"field":"services.nmae","op":"equals","value":"x"}]`:                                                                                     "services.nmae",
		`"get":["hostname"],"where":[{"field":"_group","op":"group","value":"{\"all\":true,\"rules\":[{\"field\":\"sit\",\"op\":\"equals\",\"value\":\"x\"}]}"}]`:              "sit",
		`"get":["hostname"],"where":[{"field":"services._row","op":"same_row","value":"[{\"field\":\"services.stat\",\"op\":\"equals\",\"value\":\"x\"}]"}]`:                   "services.stat",
		`"get":["services.name[contains ssh]"],"where":[{"field":"hostname","op":"equals","value":"x"},{"field":"services.nmae","op":"equals","value":"x"}],"match_all":false`: "services.nmae",
	} {
		if code, body := save(rest); code != http.StatusBadRequest || !strings.Contains(body, field) {
			t.Errorf("%s: %d %s, want 400 naming %s", rest, code, body, field)
		}
	}
	for _, rest := range []string{
		`"get":["hostname","services.name[contains ssh]","services.count","services.own_property","attr.anything","computer_group","sbom.name"]`,
		`"get":["hostname"],"where":[{"field":"site","op":"equals","value":"x"},{"field":"services._collected_at","op":"exists"},{"field":"managed","op":"equals","value":"true"}]`,
	} {
		if code, body := save(rest); code != http.StatusOK {
			t.Errorf("%s: %d %s", rest, code, body)
		}
	}
	// One stored with a field that is gone since can still be renamed.
	old, err := f.st.UpsertSavedQuestion(f.ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: name, Get: []string{"hostnme"}, CreatedBy: f.requester.Username})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), old.ID) })
	if code, body := save(`"id":"` + old.ID + `","get":["hostnme"]`); code != http.StatusOK {
		t.Errorf("renaming an old question: %d %s", code, body)
	}
}
