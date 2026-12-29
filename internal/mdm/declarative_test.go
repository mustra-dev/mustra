package mdm

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var testUpdate = DeclaredUpdate{ID: "u1", Version: "27.1", Deadline: "2027-01-15T18:00:00", CreatedAt: time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)}

func TestDeclarations(t *testing.T) {
	base, u := Declarations(nil, nil), testUpdate
	with := Declarations(&u, nil)
	if base.Token() == with.Token() || with.Token() != Declarations(&u, nil).Token() || base.Token() != Declarations(nil, nil).Token() {
		t.Fatal("the token must change with the declarations and only then")
	}
	for name, change := range map[string]func(*DeclaredUpdate){
		"version": func(u *DeclaredUpdate) { u.Version = "27.2" }, "build": func(u *DeclaredUpdate) { u.Build = "26B82" },
		"deadline": func(u *DeclaredUpdate) { u.Deadline = "2027-01-16T18:00:00" }, "page": func(u *DeclaredUpdate) { u.DetailsURL = "https://example.com" },
		"the same asked again": func(u *DeclaredUpdate) { u.ID = "u2" },
	} {
		v := testUpdate
		change(&v)
		if Declarations(&v, nil).Token() == with.Token() {
			t.Errorf("%s changed and the token did not", name)
		}
	}
	d := with.Find("configuration", declUpdateID)
	if d == nil || d.Type != "com.apple.configuration.softwareupdate.enforcement.specific" || d.ServerToken == "" ||
		d.Payload["TargetOSVersion"] != "27.1" || d.Payload["TargetLocalDateTime"] != "2027-01-15T18:00:00" || len(d.Payload) != 2 {
		t.Fatalf("%+v", d)
	}
	a := with.Find("activation", declUpdateActivationID)
	if a == nil || a.Type != "com.apple.activation.simple" || a.Payload["StandardConfigurations"].([]string)[0] != declUpdateID {
		t.Fatalf("%+v", a)
	}
	for _, c := range [][2]string{{"configuration", declUpdateActivationID}, {"asset", declUpdateID}, {"", declUpdateID}, {"configuration", "../x"}} {
		if with.Find(c[0], c[1]) != nil {
			t.Errorf("found %v", c)
		}
	}
	if base.Find("configuration", declUpdateID) != nil {
		t.Error("an update nobody asked for is declared")
	}
	// The manifest: all four lists present, the token the tokens answer has.
	raw, err := with.ItemsResponse()
	if err != nil {
		t.Fatal(err)
	}
	var items struct {
		DeclarationsToken string
		Declarations      map[string][]struct{ Identifier, ServerToken string }
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"Activations", "Configurations", "Assets", "Management"} {
		if items.Declarations[k] == nil {
			t.Errorf("no %s list", k)
		}
	}
	if len(items.Declarations["Configurations"]) != 2 || items.Declarations["Configurations"][1].ServerToken != d.ServerToken {
		t.Fatalf("%s", raw)
	}
	raw, _ = with.TokensResponse(time.Date(2027, 1, 10, 10, 0, 0, 5, time.FixedZone("", 3600)))
	if want := `{"SyncTokens":{"DeclarationsToken":"` + items.DeclarationsToken + `","Timestamp":"2027-01-10T09:00:00Z"}}`; string(raw) != want {
		t.Errorf("%s, want %s", raw, want)
	}
}

func TestDeclaredUpdateValidate(t *testing.T) {
	good := DeclaredUpdate{Version: "27.1.2", Build: "26B82a", Deadline: "2027-01-15T18:00:00", DetailsURL: "https://intranet.example.com/why?x=1"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*DeclaredUpdate){
		"no version": func(u *DeclaredUpdate) { u.Version = "" }, "no minor": func(u *DeclaredUpdate) { u.Version = "27" },
		"macOS 13": func(u *DeclaredUpdate) { u.Version = "13.7" }, "words": func(u *DeclaredUpdate) { u.Version = "27.1 beta" },
		"a line break": func(u *DeclaredUpdate) { u.Version = "27.1\n" }, "build": func(u *DeclaredUpdate) { u.Build = "latest" },
		"no deadline": func(u *DeclaredUpdate) { u.Deadline = "" }, "a zone": func(u *DeclaredUpdate) { u.Deadline = "2027-01-15T18:00:00Z" },
		"no such day": func(u *DeclaredUpdate) { u.Deadline = "2027-02-30T18:00:00" }, "http": func(u *DeclaredUpdate) { u.DetailsURL = "http://example.com" },
		"script": func(u *DeclaredUpdate) { u.DetailsURL = "javascript:alert(1)" }, "a password": func(u *DeclaredUpdate) { u.DetailsURL = "https://a:b@example.com" },
		"no host": func(u *DeclaredUpdate) { u.DetailsURL = "https:///x" }, "long": func(u *DeclaredUpdate) { u.DetailsURL = "https://example.com/" + strings.Repeat("a", 1000) },
	} {
		u := good
		change(&u)
		if u.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInstalledOn(t *testing.T) {
	for _, c := range []struct {
		version, build, os string
		builds             []string
		want               bool
	}{
		{"27.1", "", "27.0.1", nil, false}, {"27.1", "", "27.1", nil, true}, {"27.1", "", "27.1.0", nil, true}, {"27.0", "", "27", nil, true},
		{"27.1", "", "28.0", nil, true}, {"27.1", "", "", nil, false}, {"27.1", "26B82", "27.1", []string{"26B80", ""}, false},
		{"27.1", "26B82", "27.1", []string{"26B82"}, true}, {"27.1", "26B82a", "27.1", []string{"26B82", "26B82a"}, true}, {"27.1", "26B82", "27.2", nil, true},
	} {
		if got := (DeclaredUpdate{Version: c.version, Build: c.build}).InstalledOn(c.os, c.builds...); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestDeclarativeSupported(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		os         string
		supervised *bool
		can        *bool
		ok         bool
	}{
		{"14.0", nil, nil, true}, {"27.1", &yes, &yes, true}, {"13.7", &yes, nil, false}, {"", nil, nil, false}, {"beta", nil, nil, false},
		{"27.1", &no, nil, false}, {"27.1", &yes, &no, false},
	} {
		if err := DeclarativeSupported(c.os, c.supervised, DeclarativeStatus{CanEnforce: c.can}); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// declStatus is a report about testUpdate's configuration.
func declStatus(token, active, valid, reasons string) string {
	return `{"management":{"declarations":{"activations":[],"assets":[],"management":[],"configurations":[
{"identifier":"com.other","server-token":"x","active":true,"valid":"valid"},
{"identifier":"` + declUpdateID + `","server-token":"` + token + `","active":` + active + `,"valid":"` + valid + `"` + reasons + `}]}}}`
}

func TestMergeStatus(t *testing.T) {
	merge := func(old DeclarativeStatus, items, rest string) DeclarativeStatus {
		t.Helper()
		st, _, _, err := MergeStatus(old, []byte(`{"StatusItems":`+items+`,"Errors":[]`+rest+`}`))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st, os, build, err := MergeStatus(DeclarativeStatus{}, []byte(`{"StatusItems":{
"device":{"operating-system":{"version":"27.0.1","build-version":"26A500","supplemental":{"build-version":"26A500b"}}},
"softwareupdate":{"pending-version":{"os-version":"27.1","build-version":"26B82","target-local-date-time":"2027-01-15T18:00:00"},"install-state":"downloading",
"failure-reason":{"count":2,"reason":"no\u0000 space\n","timestamp":"2027-01-11T10:00:00+01:00"}},
"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["`+declTypeUpdate+`"]},"status-items":[]}}}},"Errors":[]}`))
	if err != nil || os != "27.0.1" || build != "26A500" {
		t.Fatalf("%q %q %v", os, build, err)
	}
	if st.CanEnforce == nil || !*st.CanEnforce || st.PendingVersion != "27.1" || st.InstallState != "downloading" || st.SupplementalBuild != "26A500b" ||
		st.FailureCount != 2 || st.FailureReason != "no  space" || st.FailureAt == nil || st.FailureAt.Hour() != 9 {
		t.Fatalf("%+v", st)
	}
	// What a report leaves out stays; a full one replaces it all, except the
	// capabilities, which it need not repeat.
	st = merge(st, declStatus("T", "true", "valid", ""), "")
	if len(st.Declarations) != 1 || st.Declarations[declUpdateID].Token != "T" || st.PendingVersion != "27.1" {
		t.Fatalf("%+v", st)
	}
	if full := merge(st, `{"softwareupdate":{"install-state":"none"}}`, `,"FullReport":true`); full.PendingVersion != "" || full.Declarations != nil || full.InstallState != "none" || full.CanEnforce == nil {
		t.Fatalf("%+v", full)
	}
	if len(st.Declarations) != 1 {
		t.Fatal("merging changed the status it started from")
	}
	if can := merge(st, `{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["x"]}}}}}`, "").CanEnforce; can == nil || *can {
		t.Error("a Mac that does not list the declaration can enforce it")
	}
	// An item in a form nobody expected costs only itself.
	odd := merge(st, `{"device":7,"softwareupdate":{"pending-version":[1],"install-state":{"a":1},"failure-reason":{"count":"many","reason":5}},
"management":{"declarations":{"configurations":[3,null,{"identifier":9},{"identifier":"`+declUpdateID+`","server-token":"T2","active":"yes","valid":[]}]}}}`, "")
	if odd.PendingVersion != "27.1" || odd.InstallState != "downloading" || odd.FailureCount != 0 || odd.Declarations[declUpdateID] != (DeclarationStatus{Token: "T2"}) {
		t.Fatalf("%+v", odd)
	}
	huge := merge(DeclarativeStatus{}, `{"softwareupdate":{"install-state":"`+strings.Repeat("é", 500)+`","failure-reason":{"count":1e300,"reason":"`+strings.Repeat("x", 9000)+`"}},
"device":{"operating-system":{"version":"27.1<script>"}}}`, "")
	if _, os, _, _ := MergeStatus(DeclarativeStatus{}, []byte(`{"StatusItems":{"device":{"operating-system":{"version":"99\u0000"}}}}`)); os != "" {
		t.Errorf("a version was made of %q", os)
	}
	if len(huge.InstallState) > 32 || len(huge.FailureReason) > maxUpdateText || huge.FailureCount != 1000 {
		t.Fatalf("not bounded: %+v", huge)
	}
	for name, body := range map[string]string{"nothing": "", "no items": `{"Errors":[]}`, "a list": `[]`, "null": `{"StatusItems":null}`, "text": `{"StatusItems":"x"}`,
		"cut off": `{"StatusItems":{`, "too large": `{"StatusItems":{"a":"` + strings.Repeat("a", MaxStatusBytes) + `"}}`} {
		if got, _, _, err := MergeStatus(st, []byte(body)); err == nil || got.PendingVersion != st.PendingVersion {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzMergeStatus(f *testing.F) {
	f.Add([]byte(`{"StatusItems":` + declStatus("T", "true", "invalid", `,"reasons":[{"code":"Error.X","description":"no"}]`) + `,"FullReport":true}`))
	f.Add([]byte(`{"StatusItems":{"softwareupdate":{"failure-reason":{"count":-1,"timestamp":"0000-00-00"},"pending-version":{"os-version":"27.1 (a)"}}}}`))
	f.Add([]byte(`{"StatusItems":{"device":{"operating-system":{"version":"27.1","supplemental":null}}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		st, os, build, err := MergeStatus(DeclarativeStatus{}, data)
		if err != nil {
			return
		}
		b, err := json.Marshal(st)
		if err != nil || len(b) > 16<<10 || strings.Contains(string(b), `\u0000`) || len(os) > 32 || len(build) > 32 {
			t.Fatalf("%v %d bytes %q %q", err, len(b), os, build)
		}
		var back DeclarativeStatus
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		DeclaredProgress(testUpdate, DeclaredReports{OSVersion: os, Build: build, Status: st, TurnedOn: true})
	})
}

func TestDeclaredProgress(t *testing.T) {
	u := testUpdate
	token := Declarations(&u, nil).Find("configuration", declUpdateID).ServerToken
	decl := func(token string, active bool, valid, reason string) map[string]DeclarationStatus {
		return map[string]DeclarationStatus{declUpdateID: {Token: token, Active: active, Valid: valid, Reason: reason}}
	}
	ok := decl(token, true, "valid", "")
	before, after := u.CreatedAt.Add(-time.Hour), u.CreatedAt.Add(time.Hour)
	for _, c := range []struct {
		name   string
		r      DeclaredReports
		state  string
		detail string
	}{
		{"not turned on yet", DeclaredReports{OSVersion: "27.0"}, UpdateWaiting, ""},
		{"turning it on refused", DeclaredReports{OSVersion: "27.0", Refused: "unknown command"}, UpdateFailed, "refused declarative management: unknown command"},
		{"on, nothing said", DeclaredReports{TurnedOn: true}, UpdateWaiting, ""},
		{"accepted", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok}}, UpdateAccepted, ""},
		{"an answer about an earlier one", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: decl("old", true, "invalid", "no")}}, UpdateWaiting, ""},
		{"rejected", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: decl(token, false, "invalid", "not supervised")}}, UpdateFailed, "rejected it: not supervised"},
		{"inactive", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: decl(token, false, "valid", "")}}, UpdateWaiting, "not put it in force"},
		{"downloading", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, PendingVersion: "27.1", InstallState: "downloading"}}, UpdateDownloading, ""},
		{"another version downloading", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, PendingVersion: "27.0.2", InstallState: "downloading"}}, UpdateAccepted, ""},
		{"prepared", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, PendingVersion: "27.1", InstallState: "prepared"}}, UpdateDownloaded, ""},
		{"installing", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, PendingVersion: "27.1", InstallState: "installing"}}, UpdateInstalling, ""},
		{"failed", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, InstallState: "failed", FailureCount: 3, FailureReason: "no space", FailureAt: &after}}, UpdateFailed, "no space (failed 3 times)"},
		{"failed before this was asked", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, InstallState: "failed", FailureCount: 1, FailureAt: &before}}, UpdateAccepted, ""},
		{"trying again", DeclaredReports{TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, PendingVersion: "27.1", InstallState: "downloading", FailureCount: 1, FailureReason: "no space", FailureAt: &after}}, UpdateDownloading, "earlier attempt: no space"},
		{"state none is not installed", DeclaredReports{OSVersion: "27.0", TurnedOn: true, Status: DeclarativeStatus{Declarations: ok, InstallState: "none"}}, UpdateAccepted, ""},
		{"installed", DeclaredReports{OSVersion: "27.1", TurnedOn: true}, UpdateInstalled, ""},
		{"a newer one installed", DeclaredReports{OSVersion: "27.2"}, UpdateInstalled, ""},
	} {
		if got := DeclaredProgress(u, c.r); got.State != c.state || !strings.Contains(got.Detail, c.detail) || c.detail == "" && got.Detail != "" {
			t.Errorf("%s: %+v, want %s %q", c.name, got, c.state, c.detail)
		}
	}
}

func TestCheckinDeclarativeManagement(t *testing.T) {
	msg := func(endpoint, extra string) string {
		return `<plist version="1.0"><dict><key>MessageType</key><string>DeclarativeManagement</string><key>UDID</key><string>0000FE00-1234</string>
<key>Endpoint</key><string>` + endpoint + `</string>` + extra + `</dict></plist>`
	}
	for _, e := range []string{"tokens", "declaration-items", "status", "declaration/configuration/com.mustra.mdm.update", "declaration/asset/a/b"} {
		if m, err := ParseCheckin([]byte(msg(e, ""))); err != nil || m.Endpoint != e {
			t.Errorf("%s: %v", e, err)
		}
	}
	for _, e := range []string{"", "Tokens", "tokens/", "declaration", "declaration/", "declaration/configuration", "declaration/configuration/", "declaration//x", "../status", "declaration/configuration/" + strings.Repeat("a", 600)} {
		if _, err := ParseCheckin([]byte(msg(e, ""))); err == nil {
			t.Errorf("accepted endpoint %.40q", e)
		}
	}
	if _, err := ParseCheckin([]byte(msg("tokens", `<key>UserID</key><string>4F1E2D3C-5B6A-4798</string>`))); !errors.Is(err, ErrUserChannel) {
		t.Errorf("on a user's channel: %v", err)
	}
	if _, err := ParseCheckin([]byte(msg("status", `<key>Data</key><data>`+strings.Repeat("AAAA", MaxStatusBytes/3+2)+`</data>`))); err == nil {
		t.Error("an oversized status report was accepted")
	}
	if _, err := ParseCheckin([]byte(`<plist version="1.0"><dict><key>MessageType</key><string>DeclarativeManagement</string><key>Endpoint</key><string>tokens</string></dict></plist>`)); err == nil {
		t.Error("a message naming no device was accepted")
	}
}
