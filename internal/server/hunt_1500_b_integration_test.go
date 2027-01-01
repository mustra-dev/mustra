package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"testing"
	"testing/iotest"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// An address is lent. When an endpoint has left, the next device to get it by
// DHCP is not that endpoint: it was listed as managed under its name, and
// nobody was told that it appeared.
func TestDiscoverDoesNotKnowDevicesByAnAddressTheEndpointLeft(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	gone, givenUp, here := ids[0], ids[1], ids[2]
	// A heartbeat only ever moves forward, so the one that is gone starts anew.
	if err := st.DeleteAgent(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOnRegister(ctx, gone, proto.AgentInfo{Hostname: "ring-" + gone, OS: "linux", Arch: "amd64", Version: "0.60.0"}); err != nil {
		t.Fatal(err)
	}
	n := rand.IntN(1 << 24)
	mac := func(kind byte) string {
		return fmt.Sprintf("a4:85:%02x:%02x:%02x:%02x", kind, n>>16&255, n>>8&255, n&255)
	}
	ip := func(host int) string { return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, host) }
	for i, agent := range []string{gone, givenUp, here} {
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: agent, OS: "linux", Hostname: "ring-" + agent, IPs: []string{ip(10 + i)}}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertSensorData(ctx, agent, "network", time.Now(), []byte(fmt.Sprintf(`[{"name":"eth0","mac":%q}]`, mac(byte(1+i))))); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordHeartbeat(ctx, gone, time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAgentManaged(ctx, givenUp, false, "retired by hand"); err != nil {
		t.Fatal(err)
	}
	// Strangers at the two addresses that were left, and the online endpoint
	// behind an address translation or a card it did not report.
	var neighbors []proto.NeighborInfo
	for i := range 3 {
		neighbors = append(neighbors, proto.NeighborInfo{IP: ip(10 + i), MAC: mac(byte(0x11 + i)), Interface: "eth0"})
	}
	neighbors = append(neighbors, proto.NeighborInfo{IP: ip(20), MAC: mac(1), Interface: "eth0"})
	raw, _ := json.Marshal(neighbors)
	if err := st.UpsertSensorData(ctx, here, "neighbors", time.Now(), raw); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.handleDiscover(rec, httptest.NewRequest("GET", "/api/discover", nil))
	var answer discoverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	found := map[string]discoveredHost{}
	for _, h := range answer.Hosts {
		found[h.MAC] = h
	}
	for m, want := range map[string]string{mac(0x11): "", mac(0x12): "", mac(0x13): here, mac(1): gone} {
		if h, ok := found[m]; !ok || h.AgentID != want || h.Managed != (want != "") || (h.Hostname != "") != h.Managed {
			t.Errorf("%s is listed as %+v, want endpoint %q", m, h, want)
		}
	}

	agents, err := st.ListAgents(ctx, s.staleAfter())
	if err != nil {
		t.Fatal(err)
	}
	surveyed, _ := json.Marshal(proto.NetSurveyDevice{})
	byIP, names := managedAddresses(agents)
	devices := mergeSurveyDevices(nil, []store.NetworkSurveyDevice{{Key: mac(0x11), MAC: mac(0x11), IP: ip(10), Device: surveyed, AgentID: here}}, names, byIP)
	s.markOwnCards(ctx, devices)
	if devices[0].Managed {
		t.Errorf("a surveyed stranger is listed as %+v", devices[0])
	}
}

// A scheduled survey waits for its endpoint: having found it offline once is
// not having run, and put the survey off for its whole interval.
func TestScheduledSurveyWaitsForAnOfflineEndpoint(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	s.nc = &gonats.Conn{} // nothing is sent
	ctx := context.Background()
	who, err := st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("surveyor-"), "", "survey test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), who.ID) })
	s.auth = auth.New(ctx, st, nil, false, slog.Default())
	if _, err := st.SetUserAdmin(ctx, who.ID, true); err != nil {
		t.Fatal(err)
	}
	offline := ids[0]
	if err := st.DeleteAgent(ctx, offline); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOnRegister(ctx, offline, proto.AgentInfo{Hostname: "ring-" + offline, OS: "linux", Arch: "amd64", Version: "1.40.0"}); err != nil {
		t.Fatal(err)
	}
	n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: "s", Enabled: true, AgentIDs: []string{offline}, Subnets: []string{"10.0.0.0/24"},
		Protocols: []string{proto.NetSurveyModbus}, IntervalHours: 720, PacketsPerSecond: 20, Concurrency: 8, TimeoutMillis: 1000, BudgetSeconds: 60, CreatedBy: who.Username}
	if err := st.SaveNetworkSurvey(ctx, n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.DeleteNetworkSurvey(context.Background(), n.ID) })

	if _, err := s.dispatchNetSurvey(ctx, n, "schedule"); !errors.Is(err, errSurveyNoTargets) {
		t.Errorf("with its endpoint offline: %v", err)
	}
	if got, err := st.GetNetworkSurvey(ctx, n.ID); err != nil || got.LastRunAt != nil {
		t.Errorf("it counts as having run: %+v, %v", got, err)
	}
	// Somebody who asks for a run is told why there was none.
	runs, err := s.dispatchNetSurvey(auth.WithUser(ctx, who), n, who.Username)
	if err != nil || len(runs) != 1 || runs[0].Status != "no_response" {
		t.Errorf("asked for by a person: %+v, %v", runs, err)
	}
}

// A boot file that was received and then not used stayed on the disk for good.
func TestAnUploadThatFailsLeavesNoBootFile(t *testing.T) {
	s, st := provisioningTestServer(t)
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	ctx := context.Background()
	im, err := st.SaveProvisioningImage(ctx, store.ProvisioningImage{ID: idgen.New("pim-"), Name: "leak", Family: "ubuntu", InstallSource: "http://mirror.example/a.iso"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.DeleteProvisioningImage(context.Background(), im.ID) })
	upload := func(files int, end bool) int {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("role", "kernel")
		for range files {
			part, _ := mw.CreateFormFile("file", "vmlinuz")
			_, _ = part.Write([]byte("kernel"))
		}
		var sent io.Reader = &body
		if end {
			_ = mw.Close()
		} else { // the connection breaks once the file has been sent
			_, _ = mw.CreateFormField("rest")
			body.Truncate(body.Len() - 10)
			sent = io.MultiReader(&body, iotest.ErrReader(io.ErrUnexpectedEOF))
		}
		r := httptest.NewRequest("POST", "/", sent)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		r.SetPathValue("id", im.ID)
		w := httptest.NewRecorder()
		s.handleUploadProvisioningFile(w, r.WithContext(auth.WithUser(ctx, hunt1320Admin)))
		return w.Code
	}
	for _, c := range []struct {
		files      int
		end        bool
		code, left int
	}{{1, false, 400, 0}, {2, true, 400, 0}, {1, true, 200, 1}, {1, true, 200, 1}, {1, false, 400, 1}} {
		if code := upload(c.files, c.end); code != c.code {
			t.Errorf("%+v: %d", c, code)
		}
		left, err := os.ReadDir(provisioningFileDir())
		if err != nil || len(left) != c.left {
			t.Errorf("%+v: %d files on the disk, %v", c, len(left), err)
		}
	}
}
