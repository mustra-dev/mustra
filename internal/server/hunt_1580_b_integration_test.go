package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/backupsrc"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestSurveyCutShort(t *testing.T) {
	s, st := alertsFixture(t)
	ctx := context.Background()
	keepSetting(t, st, settingDiscoverAlerts)
	if err := st.SetSetting(ctx, settingDiscoverAlerts, "", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNewSurveyDevices(ctx); err != nil {
		t.Fatal(err)
	}
	n := time.Now().UnixNano()
	net := fmt.Sprintf("10.%d.%d.", byte(n>>8), byte(n>>16))
	mac := func(i int) string { return fmt.Sprintf("00:11:33:%02x:%02x:%02x", byte(n>>8), byte(n>>16), i) }
	agent := "agt-" + strings.ReplaceAll(idgen.New(""), "-", "")[:32]
	survey := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: "cut short", AgentIDs: []string{agent}, Subnets: []string{net + "0/24"}, Protocols: []string{"snmp"}}
	if err := st.SaveNetworkSurvey(ctx, survey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.DeleteNetworkSurvey(context.Background(), survey.ID)
		_, _ = st.PruneNetworkSurveyDevices(context.Background(), time.Now().Add(time.Hour))
	})
	report := func(rep proto.NetSurveyReport) []integrationEvent {
		t.Helper()
		run := store.NetworkSurveyRun{ID: idgen.New("nsr-"), SurveyID: survey.ID, AgentID: agent, Status: "running", Subnets: survey.Subnets, BudgetSeconds: 60}
		if err := st.CreateNetworkSurveyRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		rep.RunID, rep.Probes, rep.HostsPlanned = run.ID, 254, 254
		raw, _ := json.Marshal(rep)
		if err := s.recordNetSurveyReport(ctx, proto.SensorSnapshot{AgentID: agent, Sensor: proto.SensorNetSurvey, Timestamp: time.Now(), Data: raw}); err != nil {
			t.Fatal(err)
		}
		return alertsFrom(s, "Discover")
	}
	stored := func(key string) (proto.NetSurveyDevice, store.NetworkSurveyDevice) {
		t.Helper()
		devs, err := st.ListNetworkSurveyDevices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, sd := range devs {
			if sd.Key == key {
				var d proto.NetSurveyDevice
				if err := json.Unmarshal(sd.Device, &d); err != nil {
					t.Fatal(err)
				}
				return d, sd
			}
		}
		t.Fatalf("no device %s", key)
		return proto.NetSurveyDevice{}, store.NetworkSurveyDevice{}
	}
	full := func(i int) proto.NetSurveyDevice {
		return proto.NetSurveyDevice{IP: fmt.Sprintf("%s%d", net, i), MAC: mac(i), Name: fmt.Sprintf("sw-%d", i), Protocols: []string{"snmp", "ipp"},
			Serial: "S1", Firmware: "1.2", PrinterState: "idle", Interfaces: []proto.NetSurveyInterface{{Name: "port 1", Status: "up"}}}
	}

	// The first run got as far as .5.
	report(proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{full(1)}, TimedOut: true, Reached: net + "5"})

	// The next one finds a device it had not reached, one that layer 2 alone
	// shows, and one that really is new.
	profinet := proto.NetSurveyDevice{IP: net + "4", MAC: mac(4), Name: "io-4", Protocols: []string{"profinet"}}
	got := report(proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{full(1), full(2), full(3), profinet, full(9)}, TimedOut: true, Reached: net + "200"})
	if len(got) != 2 || !strings.Contains(got[0].Title, "sw-2") || !strings.Contains(got[1].Title, "sw-3") {
		t.Errorf("want alerts for .2 and .3: %+v", got)
	}
	for i, want := range map[int]bool{1: true, 2: false, 4: true, 9: true} {
		if _, sd := stored(mac(i)); sd.Baseline != want {
			t.Errorf(".%d: baseline %v, want %v", i, sd.Baseline, want)
		}
	}

	// Cut short while reading .1, and after SNMP but before IPP for .2.
	half := proto.NetSurveyDevice{IP: net + "1", MAC: mac(1), Name: "sw-1", Model: "half", Protocols: []string{"snmp"}}
	noIPP := full(2)
	noIPP.PrinterState, noIPP.Protocols, noIPP.Firmware = "", []string{"snmp"}, "1.3"
	unknown := proto.NetSurveyDevice{IP: net + "50", MAC: mac(50), Name: "sw-50", Protocols: []string{"snmp"}}
	outside := proto.NetSurveyDevice{IP: "192.0.2.9", MAC: mac(99), Name: "outside", Protocols: []string{"snmp"}}
	report(proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{noIPP}, Partial: []proto.NetSurveyDevice{half, unknown, outside}, TimedOut: true, Reached: net + "0"})
	if d, _ := stored(mac(1)); d.Serial != "S1" || d.Firmware != "1.2" || d.PrinterState != "idle" || len(d.Interfaces) != 1 || len(d.Protocols) != 2 {
		t.Errorf("half an answer changed the device: %+v", d)
	}
	if d, _ := stored(mac(2)); d.Firmware != "1.3" || d.PrinterState != "idle" || len(d.Protocols) != 2 {
		t.Errorf("a device whose second protocol was not asked: %+v", d)
	}
	if d, _ := stored(mac(50)); d.Name != "sw-50" {
		t.Errorf("a device seen for the first time: %+v", d)
	}
	if devs, _ := st.ListNetworkSurveyDevices(ctx); len(devs) > 0 {
		for _, sd := range devs {
			if sd.MAC == mac(99) {
				t.Error("half an answer from outside the subnets was kept")
			}
		}
	}

	// A complete run does say what is gone.
	gone := full(1)
	gone.Serial, gone.Interfaces = "", nil
	report(proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{gone}})
	if d, _ := stored(mac(1)); d.Serial != "" || len(d.Interfaces) != 0 {
		t.Errorf("a complete run: %+v", d)
	}
}

func TestKeepKnownDetailsNeedsTheSameDevice(t *testing.T) {
	stored := []store.NetworkSurveyDevice{{Key: "ip:10.0.0.1", IP: "10.0.0.1", Device: json.RawMessage(`{"ip":"10.0.0.1","name":"old","serial":"S"}`)}}
	devs := []proto.NetSurveyDevice{{IP: "10.0.0.1", Name: "other"}}
	if keepKnownDetails(devs, nil, stored); devs[0].Serial != "" {
		t.Errorf("another device at the address took its serial: %+v", devs[0])
	}
	devs = []proto.NetSurveyDevice{{IP: "10.0.0.1", Name: "old"}}
	if keepKnownDetails(devs, nil, stored); devs[0].Serial != "S" {
		t.Errorf("the same device lost its serial: %+v", devs[0])
	}
}

// A guest taken out of its backup job has no newer backup than before, so
// its open alert ends without a word of recovery.
func TestBackupAlertOfAGuestNoLongerCovered(t *testing.T) {
	h := newTriageHarness(t)
	node := h.agent("pve-"+h.tag, "")
	tag := "uncovered-" + h.tag
	report := func(covered bool, last time.Duration) {
		t.Helper()
		raw, _ := json.Marshal([]proto.BackupGuest{{VMID: 90418, Name: tag, Type: "qemu", Node: tag, Covered: covered,
			LastBackup: time.Now().Add(-last).UTC().Format(time.RFC3339)}})
		if err := h.st.UpsertSensorData(h.ctx, node, string(proto.SensorBackups), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
		h.s.checkBackups(h.ctx)
	}
	titles := func() (overdue, recovered int, open bool) {
		t.Helper()
		list, _, err := h.st.ListNotifications(h.ctx, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range list {
			switch n.Title {
			case "Backup overdue: " + tag:
				overdue++
			case "Backup recovered: " + tag:
				recovered++
			}
		}
		alerts, err := h.st.BackupAlerts(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, open = alerts[tag+"/90418"]
		return
	}
	report(true, 2000*time.Hour)
	if o, r, open := titles(); o != 1 || r != 0 || !open {
		t.Fatalf("overdue: %d overdue, %d recovered, open %v", o, r, open)
	}
	report(false, 2000*time.Hour)
	if o, r, open := titles(); o != 1 || r != 0 || open {
		t.Errorf("taken out of the job: %d overdue, %d recovered, open %v; want 1, 0 and closed", o, r, open)
	}
	report(true, 2000*time.Hour)
	report(true, time.Hour)
	if o, r, open := titles(); o != 2 || r != 1 || open {
		t.Errorf("backed up again: %d overdue, %d recovered, open %v; want 2, 1 and closed", o, r, open)
	}
}

// Rubrik and Proxmox often hold the full name of a machine whose agent
// reports the short one, or the other way round.
func TestBackupItemsFindTheirEndpointByFullName(t *testing.T) {
	h := newTriageHarness(t)
	short := h.agent("bka-"+h.tag, "")
	full := h.agent("bkb-"+h.tag+".one.example.com", "")
	src, err := h.st.SaveBackupSource(h.ctx, store.BackupSource{ID: newID("bks-"), Kind: "rubrik", Name: "names", URL: "https://x.my.rubrik.com", TokenID: "t", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = h.st.DeleteBackupSource(context.Background(), src.ID) })
	want := map[string]string{
		"bka-" + h.tag:                      short,
		"BKA-" + h.tag + ".one.example.com": short,
		"bkb-" + h.tag:                      full,
		"bkb-" + h.tag + ".one.example.com": full,
		"bkb-" + h.tag + ".two.example.com": "", // another machine
		"bkc-" + h.tag + ".one.example.com": "",
	}
	now := time.Now()
	var items []backupsrc.Item
	var guests []proto.BackupGuest
	for name := range want {
		items = append(items, backupsrc.Item{Key: name, Name: name, LastBackup: &now, Protected: true})
		guests = append(guests, proto.BackupGuest{VMID: 90500 + len(guests), Name: name, Type: "qemu", Node: h.tag})
	}
	res, _ := json.Marshal(backupsrc.Result{Items: items})
	if err := h.st.RecordBackupSourcePoll(h.ctx, src.ID, res, ""); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(guests)
	if err := h.st.UpsertSensorData(h.ctx, h.agent("pve-"+h.tag, ""), string(proto.SensorBackups), now, raw); err != nil {
		t.Fatal(err)
	}
	list, err := h.s.backupStatuses(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, b := range list {
		if b.Node == h.tag {
			if seen++; b.AgentID != want[b.Name] {
				t.Errorf("guest %s is put to %q, want %q", b.Name, b.AgentID, want[b.Name])
			}
		}
	}
	systems, err := h.s.backupSystems(h.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sys := range systems {
		if sys.ID != src.ID {
			continue
		}
		for _, it := range sys.Items {
			if seen++; it.AgentID != want[it.Name] {
				t.Errorf("item %s is put to %q, want %q", it.Name, it.AgentID, want[it.Name])
			}
		}
	}
	if seen != 2*len(want) {
		t.Errorf("%d of %d rows checked", seen, 2*len(want))
	}
}

// Read as if it were empty, a body with one wrong type patched with a
// one-minute restart warning instead of the one asked for, and updated the
// agents of every ring instead of one.
func TestUnreadableBodyStartsNothing(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	for _, body := range []string{`{"restart_mode":"always","restart_warn_minutes":"30"}`, `{"restart_mode":"always"`, `[]`} {
		if w := f.applyPatches(t, f.user, f.agent, body); w.Code != 400 {
			t.Errorf("apply %s: %d %s, want 400", body, w.Code, w.Body)
		}
	}
	if runs := f.runsNaming(t, "patch-audit-"+f.agent); len(runs) != 0 {
		t.Errorf("refused requests left deployments behind: %+v", runs)
	}
	h := newTriageHarness(t)
	for body, want := range map[string]int{`{"ring":"2"}`: 400, `{"ring":2`: 400, ``: 200, `{"ring":97}`: 200} {
		if code := h.call(h.s.handleUpgradeRing, f.user, "POST", "/api/clients/upgrade", body, nil, nil); code != want {
			t.Errorf("upgrade %q: %d, want %d", body, code, want)
		}
	}
}

// openssl req -x509 marks the certificate it signs itself as an authority.
// A service that presents one still stops being trusted when it expires.
func TestExpiryOfAServedSelfSignedCertificate(t *testing.T) {
	h := newTriageHarness(t)
	id := h.agent("tls-"+h.tag, "")
	exp := time.Now().Add(5 * 24 * time.Hour).UTC().Format(time.RFC3339)
	cert := func(name, path string, trust bool) proto.CertificateInfo {
		return proto.CertificateInfo{Path: path, Subject: name + h.tag, Issuer: name + h.tag, Fingerprint: name + h.tag, NotAfter: exp,
			DaysLeft: 5, IsCA: true, SelfSigned: true, TrustStore: trust}
	}
	raw, _ := json.Marshal([]proto.CertificateInfo{
		cert("served", "/etc/nginx/tls.pem", false), cert("served", "tls://127.0.0.1:443", false),
		cert("kept", "/etc/nginx/ca.pem", false), cert("root", "/etc/ssl/cert.pem", true),
		// Kept where the system keeps its roots, which is what it is filed as.
		cert("filed", "/etc/ssl/certs/web.pem", true), cert("filed", "tls://127.0.0.1:8443", false),
	})
	if err := h.st.UpsertSensorData(h.ctx, id, string(proto.SensorCertificates), time.Now(), raw); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range h.s.expiringItems(h.ctx, map[string]bool{"fleet": true}) {
		if strings.HasSuffix(it.Name, h.tag) {
			got = append(got, strings.TrimSuffix(it.Name, h.tag))
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"filed", "served"}) {
		t.Errorf("announced %v, want only the ones a service presents", got)
	}
}
