package mdm

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// testVersionList has the form of Apple's list in December 2026.
const testVersionList = `{"PublicAssetSets":{"iOS":[{"ProductVersion":"27.9","Build":"24A1","SupportedDevices":["iPhone17,1"]}],
"macOS":[{"ProductVersion":"27.1","Build":"26B82","PostingDate":"2026-12-21","ExpirationDate":"2027-03-29","SupportedDevices":["J314sAP","J413AP"]}]},
"AssetSets":{"macOS":[
 {"ProductVersion":"27.1","Build":"26B82","PostingDate":"2026-12-21","ExpirationDate":"2027-03-29","SupportedDevices":["J314sAP","J413AP","J700AP"]},
 {"ProductVersion":"27.0.1","Build":"26A434","PostingDate":"2026-09-28","ExpirationDate":"2027-01-24","SupportedDevices":["J314sAP"]},
 {"ProductVersion":"15.8.5","Build":"24H350","ExpirationDate":"2027-03-29","SupportedDevices":["J314sAP","Mac-937A206F2EE63C01"]},
 {"ProductVersion":"12.7.6","Build":"21H1320","ExpirationDate":"2027-03-29","SupportedDevices":["J314sAP"]}]},
"PublicBackgroundSecurityImprovements":{"macOS":[{"ProductVersion":"26.3.2","ProductVersionExtra":"(a)","Build":"25D771400a","ExpirationDate":"2027-03-29","SupportedDevices":["J314sAP"]}]}}`

func TestOSVersions(t *testing.T) {
	l, err := ParseOSVersions([]byte(testVersionList))
	if err != nil || len(l) != 5 {
		t.Fatalf("%v %+v", err, l)
	}
	now := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		version, build, device string
		at                     time.Time
		want                   string
	}{
		{"27.1", "", "J314sAP", now, OfferYes}, {"27.1", "26B82", "j314sap", now, OfferYes}, {"27.1.0", "", "J700AP", now, OfferYes},
		{"27.1", "26B83", "J314sAP", now, OfferNo}, {"27.2", "", "J314sAP", now, OfferNo}, {"27.2", "", "", now, OfferNo},
		{"27.1", "", "Mac-937A206F2EE63C01", now, OfferNo}, {"27.1", "", "", now, OfferUnknownModel},
		{"27.0.1", "", "J314sAP", now, OfferYes}, {"27.0.1", "", "J314sAP", time.Date(2027, 1, 25, 11, 0, 0, 0, time.UTC), OfferYes},
		{"27.0.1", "", "J314sAP", time.Date(2027, 1, 25, 13, 0, 0, 0, time.UTC), OfferNo},
		// An improvement to 26.3.2 does not offer 26.3.2.
		{"26.3.2", "", "J314sAP", now, OfferNo}, {"26.3.2", "25D771400a", "J314sAP", now, OfferYes},
		{"27.9", "", "", now, OfferNo},
	} {
		if got := l.Check(c.version, c.build, c.device, c.at); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
	if got := (OSVersions{}).Check("27.1", "", "J314sAP", now); got != OfferUnchecked {
		t.Errorf("without a list: %s", got)
	}
	if got := l.For("J314sAP", now); !slices.Equal(got, []string{"27.1", "27.0.1", "15.8.5"}) {
		t.Errorf("%v", got)
	}
	for _, c := range []struct {
		device          string
		major           int
		version, posted string
	}{
		{"J314sAP", 0, "27.1", "2026-12-21"}, {"J314sAP", 15, "15.8.5", ""}, {"J314sAP", 26, "", ""},
		{"j700ap", 27, "27.1", "2026-12-21"}, {"Mac-937A206F2EE63C01", 0, "15.8.5", ""}, {"J999AP", 0, "", ""}, {"", 0, "", ""},
	} {
		if v, posted := l.Newest(c.device, c.major, now); v != c.version || posted != c.posted {
			t.Errorf("newest for %+v: %q %q", c, v, posted)
		}
	}
	if got := l.For("J413AP", now); !slices.Equal(got, []string{"27.1"}) {
		t.Errorf("%v", got)
	}
	for name, s := range map[string]string{"empty": "", "not JSON": "<html>", "an array": "[]", "null": "null", "nothing": "{}",
		"another shape": `{"AssetSets":[1,2]}`, "no Mac": `{"AssetSets":{"iOS":[{"ProductVersion":"27.1"}]}}`,
		"only improvements": `{"PublicBackgroundSecurityImprovements":{"macOS":[{"ProductVersion":"26.3.2","Build":"25D771400a","SupportedDevices":["J314sAP"]}]}}`,
		"hostile entries":   `{"AssetSets":{"macOS":[null,7,{"ProductVersion":"27.1\u0000","Build":"26B82","SupportedDevices":["J1"]},{"ProductVersion":"27.1","Build":"26B82","SupportedDevices":["<b>",{}]}]}}`,
		"too large":         `{"x":"` + strings.Repeat("a", maxVersionsBytes) + `"}`} {
		if l, err := ParseOSVersions([]byte(s)); err == nil {
			t.Errorf("%s: %+v", name, l)
		}
	}
	var many []string
	for i := range maxVersionEntries + 1 {
		many = append(many, fmt.Sprintf(`{"ProductVersion":"27.%d.%d","Build":"26B%d","SupportedDevices":["J1"]}`, i/900, i%900, i))
	}
	if _, err := ParseOSVersions([]byte(`{"AssetSets":{"macOS":[` + strings.Join(many, ",") + `]}}`)); err == nil {
		t.Error("no bound on entries")
	}
}

func FuzzParseOSVersions(f *testing.F) {
	f.Add([]byte(testVersionList))
	f.Add([]byte(`{"AssetSets":{"macOS":[{"ProductVersion":"27","Build":"1","ExpirationDate":"9999-99-99","SupportedDevices":["a","a"]}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := ParseOSVersions(data)
		if err != nil {
			return
		}
		for _, v := range l {
			if !osVersionPattern.MatchString(v.Version) || !osBuildPattern.MatchString(v.Build) || len(v.Devices) == 0 || len(v.Devices) > maxVersionDevices {
				t.Fatalf("%+v", v)
			}
		}
		for _, v := range l.For("", time.Now()) {
			if (DeclaredUpdate{Version: v, Deadline: "2027-01-15T18:00:00"}).Validate() != nil {
				t.Fatalf("suggested %q, which cannot be asked for", v)
			}
		}
		if b, err := json.Marshal(l); err != nil || len(b) > 4*len(data)+1024 {
			t.Fatalf("%v, %d bytes from %d", err, len(b), len(data))
		}
	})
}

func TestFetchOSVersions(t *testing.T) {
	status, body := http.StatusOK, testVersionList
	var got *http.Request
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	srv.StartTLS()
	defer srv.Close()
	fetch := func(c *http.Client) (OSVersions, error) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/v2/pmv", nil)
		if err != nil {
			t.Fatal(err)
		}
		return FetchOSVersions(req, c)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	good := versionsClient(roots)
	if l, err := fetch(good); err != nil || len(l) != 5 {
		t.Fatalf("%v %d", err, len(l))
	}
	if got.Method != http.MethodGet || got.URL.RawQuery != "" || got.ContentLength > 0 || got.Header.Get("User-Agent") != "mustra" || got.Header.Get("Cookie") != "" {
		t.Errorf("the request says more than it should: %+v", got)
	}
	// The real client trusts Apple's root and does not wave others through.
	apple, err := VersionsClient()
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	if _, err := fetch(apple); err == nil || got != nil {
		t.Fatalf("a server with an unknown certificate was asked: %v", err)
	}
	for _, c := range []struct {
		status int
		body   string
	}{{http.StatusFound, ""}, {http.StatusServiceUnavailable, testVersionList}, {http.StatusOK, "<html>"}, {http.StatusOK, strings.Repeat(" ", maxVersionsBytes) + testVersionList}} {
		status, body = c.status, c.body
		if _, err := fetch(good); err == nil {
			t.Errorf("accepted %d with %d bytes", c.status, len(c.body))
		}
	}
	b, _ := pem.Decode([]byte(appleRootCA))
	if sum := sha256.Sum256(b.Bytes); hex.EncodeToString(sum[:]) != "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024" {
		t.Error("the embedded root is not Apple's")
	}
}

func TestUpdateSettings(t *testing.T) {
	yes, no := true, false
	full := UpdateSettings{MajorDeferralDays: 90, MinorDeferralDays: 7, SystemDeferralDays: 1, Download: "AlwaysOn", InstallOS: "Allowed", InstallSecurity: "AlwaysOn", Notifications: &no}
	for name, c := range map[string]struct {
		s  UpdateSettings
		ok bool
	}{
		"all": {full, true}, "notifications alone": {UpdateSettings{Notifications: &yes}, true}, "nothing": {UpdateSettings{}, false},
		"91 days": {UpdateSettings{MajorDeferralDays: 91}, false}, "negative": {UpdateSettings{SystemDeferralDays: -1}, false},
		"another word": {UpdateSettings{Download: "alwayson"}, false}, "install without download": {UpdateSettings{Download: "AlwaysOff", InstallOS: "AlwaysOn"}, false},
	} {
		if err := c.s.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	set := Declarations(nil, &full)
	d := set.Find("configuration", declSettingsID)
	b, _ := json.Marshal(d.Payload)
	if want := `{"AutomaticActions":{"Download":"AlwaysOn","InstallOSUpdates":"Allowed","InstallSecurityUpdate":"AlwaysOn"},"Deferrals":{"MajorPeriodInDays":90,"MinorPeriodInDays":7,"SystemPeriodInDays":1},"Notifications":false}`; d.Type != "com.apple.configuration.softwareupdate.settings" || string(b) != want {
		t.Fatalf("%s %s", d.Type, b)
	}
	if b, _ := json.Marshal(Declarations(nil, &UpdateSettings{Notifications: &yes}).Find("configuration", declSettingsID).Payload); string(b) != `{"Notifications":true}` {
		t.Errorf("settings nobody chose are declared: %s", b)
	}
	// The two are independent: changing the settings does not make the
	// update a new one.
	u := testUpdate
	both := Declarations(&u, &full)
	if both.Token() == set.Token() || both.Find("configuration", declUpdateID).ServerToken != Declarations(&u, nil).Find("configuration", declUpdateID).ServerToken {
		t.Error("tokens")
	}
	if !full.Same(full) || full.Same(UpdateSettings{Download: "AlwaysOn"}) {
		t.Error("Same")
	}
	report := func(valid string) DeclarativeStatus {
		st, _, _, err := MergeStatus(DeclarativeStatus{}, []byte(`{"StatusItems":{"softwareupdate":{"device-id":"J314sAP"},"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["`+declTypeUpdate+`"]}}},
"declarations":{"configurations":[{"identifier":"`+declSettingsID+`","server-token":"`+d.ServerToken+`","active":true,"valid":"`+valid+`"}]}}}}`))
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := report("valid")
	if state, _ := full.Acceptance(st); state != DeclarationAccepted || st.DeviceID != "J314sAP" || st.CanSet == nil || *st.CanSet || !*st.CanEnforce {
		t.Errorf("%s %+v", state, st)
	}
	if state, _ := full.Acceptance(report("invalid")); state != DeclarationRejected {
		t.Error(state)
	}
	if st, _, _, _ := MergeStatus(st, []byte(`{"StatusItems":{"softwareupdate":{"device-id":"<b>"}},"FullReport":true}`)); st.DeviceID != "J314sAP" {
		t.Errorf("device ID %q", st.DeviceID)
	}
	for _, c := range []struct {
		os         string
		supervised *bool
		st         DeclarativeStatus
		ok         bool
	}{{"15.0", nil, DeclarativeStatus{}, true}, {"27.0", &yes, DeclarativeStatus{}, true}, {"14.8", &yes, DeclarativeStatus{}, false}, {"", nil, DeclarativeStatus{}, false},
		{"27.0", &no, DeclarativeStatus{}, false}, {"27.0", &yes, st, false}} {
		if err := SettingsSupported(c.os, c.supervised, c.st); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
