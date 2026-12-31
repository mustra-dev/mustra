package server

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The expected value comes from the Python reference that a real Guacamole
// 1.6 accepted (HMAC-SHA256, prepended, AES-128-CBC, zero IV, PKCS#7).
func TestGuacamoleSealMatchesReference(t *testing.T) {
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	got, err := guacamoleSeal(key, []byte(`{"username":"alex","expires":1,"connections":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := "GJjvaQeFeIgYmIIT9zMazP/wmZ+3PRUKCxnmZobp78UaJJ+2ztWhA6DDzWtR2lQhxIk619BXMpcRsQp0izmxE0XGzYA54nCQEueyWuPpB8sLY39S4VHkfn7MWXmKdjH9"; got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestRemoteProtocolsAndAddress(t *testing.T) {
	win := store.AgentRecord{OS: "windows", IPs: []string{"fd81::1", "10.0.10.103"}}
	mac := store.AgentRecord{OS: "darwin", IPs: []string{"100.64.0.7", "10.0.10.143"}}
	ha := store.AgentRecord{OS: "linux", Platform: "haos", Hostname: "homeassistant"}
	if p := remoteProtocols(win); len(p) != 2 || p[0] != "rdp" || p[1] != "shadow" {
		t.Errorf("windows: %v", p)
	}
	if p := remoteProtocols(mac); len(p) != 2 || p[0] != "vnc" {
		t.Errorf("mac: %v", p)
	}
	if remoteProtocols(ha) != nil {
		t.Error("Home Assistant OS has nothing to connect to")
	}
	if a := remoteAddress(win, nil); a != "10.0.10.103" {
		t.Errorf("windows address %s", a)
	}
	// A private LAN address beats the Tailscale CGNAT one.
	if a := remoteAddress(mac, nil); a != "10.0.10.143" {
		t.Errorf("mac address %s", a)
	}
	if a := remoteAddress(ha, nil); a != "homeassistant" {
		t.Errorf("fallback %s", a)
	}
	if got := fillRemoteTemplate("https://gw/x?h={ip}&p={protocol}:{port}&n={hostname}", store.AgentRecord{Hostname: "dc 01"}, "rdp", "10.0.0.5", "3389"); got != "https://gw/x?h=10.0.0.5&p=rdp:3389&n=dc+01" {
		t.Errorf("template %s", got)
	}
}

// Bridges to containers and virtual machines have private addresses that only
// the endpoint itself can reach, and it often lists them first.
func TestRemoteAddressIsNotAVirtualAdapters(t *testing.T) {
	card := func(name, mac string, routed bool, addresses ...string) proto.NetworkInterfaceInfo {
		c := proto.NetworkInterfaceInfo{Name: name, MAC: mac, Addresses: addresses, Up: true}
		if routed {
			c.Gateways = []proto.GatewayInfo{{Address: "10.0.0.1"}}
		}
		return c
	}
	const mac = "3c:2a:f4:6b:91:0e"
	for _, c := range []struct {
		name, want string
		ips        []string
		cards      []proto.NetworkInterfaceInfo
	}{
		{"docker first", "10.0.0.5", []string{"172.17.0.1", "10.0.0.5"},
			[]proto.NetworkInterfaceInfo{card("docker0", mac, false, "172.17.0.1/16"), card("eth0", mac, true, "10.0.0.5/24")}},
		{"a public server with docker", "203.0.113.9", []string{"172.17.0.1", "203.0.113.9"},
			[]proto.NetworkInterfaceInfo{card("docker0", mac, false, "172.17.0.1/16"), card("eth0", mac, true, "203.0.113.9/24")}},
		{"a public server with a private card", "10.0.0.5", []string{"203.0.113.9", "10.0.0.5"},
			[]proto.NetworkInterfaceInfo{card("eth0", mac, true, "203.0.113.9/24"), card("eth1", mac, false, "10.0.0.5/24")}},
		{"Hyper-V host", "10.0.0.5", []string{"172.28.16.1", "10.0.0.5"},
			[]proto.NetworkInterfaceInfo{card("vEthernet (Default Switch)", mac, false, "172.28.16.1/20"), card("vEthernet (LAN)", mac, true, "10.0.0.5/24")}},
		{"VirtualBox, before gateways were reported", "10.0.0.5", []string{"192.168.56.1", "10.0.0.5"},
			[]proto.NetworkInterfaceInfo{card("VirtualBox Host-Only Network", mac, false, "192.168.56.1/24"), card("Ethernet", mac, false, "10.0.0.5/24")}},
		{"a tunnel that takes all traffic", "10.0.0.5", []string{"10.8.0.2", "10.0.0.5"},
			[]proto.NetworkInterfaceInfo{card("tun0", "", true, "10.8.0.2/24"), card("wlan0", mac, true, "10.0.0.5/24")}},
		{"nothing but a bridge", "172.17.0.1", []string{"100.64.0.7", "172.17.0.1"},
			[]proto.NetworkInterfaceInfo{card("docker0", mac, false, "172.17.0.1/16")}},
		{"an address the cards no longer have", "10.0.0.6", []string{"10.0.0.6"},
			[]proto.NetworkInterfaceInfo{card("eth0", mac, true, "10.0.0.5/24")}},
	} {
		if got := remoteAddress(store.AgentRecord{Hostname: "h", IPs: c.ips}, c.cards); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Logging out is how a remote desktop ends with its Jump Gate window; a
// session Guacamole already dropped counts as ended, anything else retries.
func TestGuacamoleLogout(t *testing.T) {
	var gotPath, gotMethod string
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		w.WriteHeader(status)
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL + "/guacamole")
	c := remoteConfig{GuacURL: srv.URL + "/guacamole", guacBaseURL: base}
	s := &Server{}
	if err := s.guacamoleLogout(context.Background(), c, "TOKEN/1"); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/guacamole/api/tokens/TOKEN/1" {
		t.Fatalf("got %s %s", gotMethod, gotPath)
	}
	status = http.StatusNotFound
	if err := s.guacamoleLogout(context.Background(), c, "gone"); err != nil {
		t.Fatalf("an already-ended session must count as ended: %v", err)
	}
	status = http.StatusInternalServerError
	if err := s.guacamoleLogout(context.Background(), c, "x"); err == nil {
		t.Fatal("a failed logout must be reported so the sweep retries it")
	}
}
