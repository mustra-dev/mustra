package server

// Network discovery memory: a pass every few minutes records what the
// endpoints' neighbour tables show (network_devices), looks up names by
// reverse DNS, and raises an alert for a device never seen before. The
// first pass on an empty table is the baseline and alerts on nothing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	// Comma-separated DNS servers asked for reverse lookups (the router
	// that hands out DHCP leases knows the names); empty: the server's own
	// resolver.
	settingDiscoverDNS = "discover.dns_servers"
	// "off" silences new-device alerts.
	settingDiscoverAlerts = "discover.alert_new"

	discoverEvery       = 5 * time.Minute
	discoverNameRefresh = 24 * time.Hour
	// discoverNameRetry is when a lookup is repeated that no DNS server
	// answered.
	discoverNameRetry    = time.Hour
	discoverNamesPerPass = 60
	// discoverAddressMoved is how much later another device must be seen at an
	// address for it to have moved: two sites can use the same one at a time.
	discoverAddressMoved = time.Hour
	// discoverNewFor is how long a device counts as new.
	discoverNewFor = 24 * time.Hour
	// discoverAlertsMax is how many new devices one pass or one survey report
	// announces one by one. More than that (the first endpoint at a new site,
	// a protocol was added, a network was rebuilt) is one alert that sums
	// them up.
	discoverAlertsMax = 5
)

func (s *Server) discoverLoop(ctx context.Context) {
	ticker := time.NewTicker(discoverEvery)
	defer ticker.Stop()
	for {
		s.discoverPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) discoverPass(ctx context.Context) {
	hosts, _, _, err := s.discoverHosts(ctx)
	if err != nil {
		s.logger.Warn("discovery pass failed", "error", err)
		return
	}
	before, err := s.store.CountNetworkDevices(ctx)
	if err != nil {
		return
	}
	seen := make([]store.NetworkDevice, 0, len(hosts))
	managed := map[string]bool{}
	for _, h := range hosts {
		seen = append(seen, store.NetworkDevice{MAC: h.MAC, IP: h.IP, Vendor: h.Vendor, SeenBy: h.SeenBy, LastSeen: h.LastSeen})
		managed[h.MAC] = h.Managed
	}
	created, err := s.store.ObserveNetworkDevices(ctx, seen)
	if err != nil {
		s.logger.Warn("recording discovered devices failed", "error", err)
	}
	// Normally announced as each report arrives; this catches what a restart
	// in between left behind.
	s.alertNewSurveyDevices(ctx)
	s.lookupDeviceNames(ctx)
	if len(created) == 0 {
		return
	}
	if before == 0 {
		// Baseline: everything already on the network is not news.
		_ = s.store.MarkNetworkBaseline(ctx, created)
		return
	}
	s.alertNewDevices(ctx, created, managed)
}

// newDevice is a device to announce; short is what names it among many.
type newDevice struct{ what, short, body string }

// notifyNewDevices announces them one by one, or many of them in one alert.
func (s *Server) notifyNewDevices(ctx context.Context, news []newDevice, foundBy string) {
	if len(news) > discoverAlertsMax {
		var names []string
		for _, n := range news {
			names = append(names, n.short)
		}
		s.notify(ctx, "warning", "Discover", fmt.Sprintf("%d new devices on the network", len(news)),
			foundBy+safeTruncate(strings.Join(capList(names, 10), ", "), 400), "/discover")
		return
	}
	for _, n := range news {
		s.notify(ctx, "warning", "Discover", "New device on the network: "+n.what, n.body, "/discover")
	}
}

// alertNewDevices notifies of the devices that appeared for the first
// time, skipping devices Mustra manages and randomized (private) MACs,
// which phones rotate and which would otherwise alert every few days.
func (s *Server) alertNewDevices(ctx context.Context, macs []string, managed map[string]bool) {
	settings, _ := s.store.GetAllSettings(ctx)
	devices, err := s.store.ListNetworkDevices(ctx)
	if err != nil {
		return
	}
	isNew := map[string]bool{}
	for _, m := range macs {
		isNew[m] = true
	}
	var done []string
	var news []newDevice
	for _, d := range devices {
		if !isNew[d.MAC] {
			continue
		}
		done = append(done, d.MAC)
		if managed[d.MAC] || d.Ignored || settings[settingDiscoverAlerts] == "off" || randomizedMAC(d.MAC) {
			continue
		}
		what := firstNonEmpty(d.Name, d.Vendor, "unknown device")
		short := what
		if d.IP != "" {
			short += " (" + d.IP + ")"
		}
		news = append(news, newDevice{what, short, strings.Join(nonEmpty(d.IP, d.MAC, d.Vendor, "seen by "+strings.Join(d.SeenBy, ", ")), " · ")})
		s.audit(ctx, auditEvent{Action: "discover.new_device", Actor: "system", Target: firstNonEmpty(d.Name, d.IP), Severity: "notice",
			Detail: map[string]any{"mac": d.MAC, "ip": d.IP, "vendor": d.Vendor, "seen_by": d.SeenBy}})
	}
	s.notifyNewDevices(ctx, news, "")
	_ = s.store.SetNetworkDeviceAlerted(ctx, done)
}

// alertNewSurveyDevices raises the same alert for devices only a network
// survey has found, under the same setting and exceptions. Devices found by
// a survey's first look at a network are its baseline and never reach here
// (markSurveyBaseline).
func (s *Server) alertNewSurveyDevices(ctx context.Context) {
	// Claimed even when alerts are off, so turning them on later does not
	// announce everything found in the meantime.
	devs, err := s.store.ClaimNewSurveyDevices(ctx)
	if err != nil {
		s.logger.Warn("could not read new survey devices", "error", err)
		return
	}
	if len(devs) == 0 {
		return
	}
	if v, _ := s.store.GetSetting(ctx, settingDiscoverAlerts); v == "off" {
		return
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		s.logger.Warn("could not tell managed endpoints from new survey devices", "error", err)
	}
	managed, hostnames := managedAddresses(agents)
	var news []newDevice
	devices := mergeSurveyDevices(nil, devs, hostnames, managed)
	s.markOwnCards(ctx, devices)
	for _, h := range devices {
		if h.Managed || h.Ignored || randomizedMAC(h.MAC) {
			continue
		}
		what := firstNonEmpty(h.Survey.Name, strings.TrimSpace(h.Vendor+" "+h.Survey.Model), h.DeviceType, "unknown device")
		news = append(news, newDevice{what, what, strings.Join(nonEmpty(h.IP, h.MAC, h.Vendor, "found by a network survey from "+h.Survey.SurveyedBy), " · ")})
		s.audit(ctx, auditEvent{Action: "discover.new_device", Actor: "system", Target: firstNonEmpty(h.Survey.Name, h.IP, h.MAC), Severity: "notice",
			Detail: map[string]any{"mac": h.MAC, "ip": h.IP, "vendor": h.Vendor, "survey_id": h.Survey.SurveyID, "seen_by": h.SeenBy}})
	}
	s.notifyNewDevices(ctx, news, "Found by a network survey: ")
}

func nonEmpty(v ...string) []string {
	var out []string
	for _, x := range v {
		if strings.TrimSpace(x) != "" && x != "seen by " {
			out = append(out, x)
		}
	}
	return out
}

// randomizedMAC: the locally-administered bit, which privacy MACs set.
func randomizedMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b := strings.ToLower(mac)[1]
	return b == '2' || b == '6' || b == 'a' || b == 'e'
}

// lookupDeviceNames asks DNS for the names of devices not looked up in a
// day, a bounded number per pass.
func (s *Server) lookupDeviceNames(ctx context.Context) {
	devices, err := s.store.ListNetworkDevices(ctx)
	if err != nil {
		return
	}
	settings, _ := s.store.GetAllSettings(ctx)
	resolvers := discoverResolvers(settings[settingDiscoverDNS])
	// DNS names whoever holds an address now. A device that has gone, or was
	// given another, would take that one's name or lose its own.
	holder := map[string]time.Time{}
	for _, d := range devices {
		if d.LastSeen.After(holder[d.IP]) {
			holder[d.IP] = d.LastSeen
		}
	}
	n := 0
	for _, d := range devices {
		if time.Since(d.LastSeen) > discoverNameRefresh || holder[d.IP].Sub(d.LastSeen) > discoverAddressMoved {
			continue
		}
		if d.IP == "" || (d.NameAt != nil && time.Since(*d.NameAt) < discoverNameRefresh) {
			continue
		}
		if n++; n > discoverNamesPerPass {
			break
		}
		name, answered := reverseName(ctx, resolvers, d.IP)
		if !answered {
			_ = s.store.RetryNetworkDeviceName(ctx, d.MAC, time.Now().Add(discoverNameRetry-discoverNameRefresh))
			continue
		}
		_ = s.store.SetNetworkDeviceName(ctx, d.MAC, name)
	}
}

func discoverResolvers(list string) []*net.Resolver {
	var out []*net.Resolver
	for _, srv := range strings.Split(list, ",") {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(srv, "53")
		}
		addr := srv
		out = append(out, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", addr)
		}})
	}
	if len(out) == 0 {
		out = append(out, net.DefaultResolver)
	}
	return out
}

// reverseName returns the first PTR answer that looks like a name. Some
// routers answer with the MAC in hex for clients that sent no hostname;
// that is not a name. answered is false when there is no name and a server
// failed to answer: it may be the one that knows it.
func reverseName(ctx context.Context, resolvers []*net.Resolver, ip string) (name string, answered bool) {
	answered = true
	for _, r := range resolvers {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		names, err := r.LookupAddr(lctx, ip)
		cancel()
		if err != nil {
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				answered = false
			}
			continue
		}
		for _, n := range names {
			n = strings.TrimSuffix(n, ".")
			if usefulDeviceName(n) {
				return n, true
			}
		}
	}
	return "", answered
}

func usefulDeviceName(n string) bool {
	if n == "" || net.ParseIP(n) != nil {
		return false
	}
	first, _, _ := strings.Cut(n, ".")
	if len(first) == 12 && strings.Trim(strings.ToLower(first), "0123456789abcdef") == "" {
		return false // a MAC address spelled as a name
	}
	return !strings.HasSuffix(n, ".in-addr.arpa")
}

// updateNetworkDeviceRequest is the body of PUT /api/discover/devices/{mac}.
type updateNetworkDeviceRequest struct {
	Label   *string `json:"label"`
	Ignored *bool   `json:"ignored"`
}

// PUT /api/discover/devices/{mac} {"label":"…","ignored":true}. The path
// takes a device's key from GET /api/discover: its MAC, or "ip:<address>".
func (s *Server) handleUpdateNetworkDevice(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(r.PathValue("mac"))
	var body updateNetworkDeviceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if body.Label != nil {
		v := strings.TrimSpace(*body.Label)
		if utf8.RuneCountInString(v) > 120 {
			http.Error(w, "the label is too long", http.StatusBadRequest)
			return
		}
		body.Label = &v
	}
	ok, err := s.store.UpdateNetworkDevice(r.Context(), mac, body.Label, body.Ignored)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such device", http.StatusNotFound)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "discover.device", Actor: auth.CurrentUser(r.Context()).Username, Target: mac, Severity: "info",
		Detail: map[string]any{"label": body.Label, "ignored": body.Ignored}})
	w.WriteHeader(http.StatusNoContent)
}

// discoverSettingsRequest is the body of POST /api/discover/settings.
type discoverSettingsRequest struct {
	DNSServers *string `json:"dns_servers"`
	AlertNew   *bool   `json:"alert_new"`
}

// POST /api/discover/settings {"dns_servers":"10.0.0.1","alert_new":true}
func (s *Server) handleDiscoverSettings(w http.ResponseWriter, r *http.Request) {
	var body discoverSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&body); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	ctx, who := r.Context(), auth.CurrentUser(r.Context()).Username
	if body.DNSServers != nil {
		var clean []string
		for _, srv := range strings.Split(*body.DNSServers, ",") {
			srv = strings.TrimSpace(srv)
			if srv == "" {
				continue
			}
			host := srv
			if h, _, err := net.SplitHostPort(srv); err == nil {
				host = h
			}
			if net.ParseIP(host) == nil {
				http.Error(w, "DNS servers are IP addresses, comma separated (optionally with :port)", http.StatusBadRequest)
				return
			}
			clean = append(clean, srv)
		}
		if err := s.store.SetSetting(ctx, settingDiscoverDNS, strings.Join(clean, ","), who); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// New servers: look every name up again on the next pass.
		_ = s.store.ResetNetworkDeviceNames(ctx)
	}
	if body.AlertNew != nil {
		_ = s.store.SetSetting(ctx, settingDiscoverAlerts, map[bool]string{true: "", false: "off"}[*body.AlertNew], who)
	}
	s.audit(ctx, auditEvent{Action: "settings.discover", Actor: who, Target: "discover", Severity: "notice",
		Detail: map[string]any{"dns_servers": body.DNSServers, "alert_new": body.AlertNew}})
	go s.discoverPass(context.WithoutCancel(ctx))
	w.WriteHeader(http.StatusNoContent)
}
