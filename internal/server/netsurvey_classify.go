package server

import (
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Device types Discover filters by. Decided here rather than on the
// endpoint so the rules can improve without an agent update.
const (
	devTypePrinter    = "printer"
	devTypeSwitch     = "switch"
	devTypeRouter     = "router"
	devTypeFirewall   = "firewall"
	devTypeAP         = "access-point"
	devTypePLC        = "plc"
	devTypeHMI        = "hmi"
	devTypeDrive      = "drive"
	devTypeIO         = "io-device"
	devTypeBuilding   = "building-controller"
	devTypeUPS        = "ups"
	devTypeNAS        = "nas"
	devTypeCamera     = "camera"
	devTypeHost       = "host"
	devTypeIndustrial = "industrial"
	devTypeOther      = "other"
)

// classifyDevice names what kind of device a survey found, from what it
// said about itself. Industrial and building protocols decide first: a
// PLC that also answers SNMP is a PLC. Then printers (an IPP answer or
// Printer-MIB supplies are unambiguous), then SNMP's description,
// vendor and sysServices.
func classifyDevice(d proto.NetSurveyDevice) string {
	has := func(p string) bool {
		for _, x := range d.Protocols {
			if x == p {
				return true
			}
		}
		return false
	}
	text := strings.ToLower(d.Description + " " + d.Model + " " + d.Name)
	anyOf := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(text, w) {
				return true
			}
		}
		return false
	}
	// Short words are part of others: a host named "backups" is no UPS. A
	// digit may follow one, as in "nas01".
	words := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	word := func(short ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool {
			return slices.Contains(short, strings.TrimRight(w, "0123456789"))
		})
	}
	switch {
	case has(proto.NetSurveyENIP):
		switch d.DeviceTypeCode {
		case 0x0E:
			return devTypePLC
		case 0x18:
			return devTypeHMI
		case 0x02, 0x13:
			return devTypeDrive
		case 0x07, 0x0C:
			return devTypeIO
		case 0x2C:
			return devTypeSwitch
		}
		return devTypeIndustrial
	case has(proto.NetSurveyProfinet):
		if strings.Contains(d.DeviceRole, "io-controller") {
			return devTypePLC
		}
		return devTypeIO
	case has(proto.NetSurveyBACnet):
		return devTypeBuilding
	case has(proto.NetSurveyModbus):
		if anyOf("plc", "controller", "cpu") {
			return devTypePLC
		}
		return devTypeIndustrial
	case has(proto.NetSurveyIPP), len(d.Supplies) > 0, d.PrinterState != "",
		anyOf("printer", "laserjet", "officejet", "deskjet", "imagerunner", "workcentre", "bizhub", "ecosys"):
		return devTypePrinter
	}
	vendor := strings.ToLower(d.Vendor)
	switch {
	case anyOf("firewall", "fortigate", "pan-os", "pfsense", "opnsense") || word("asa") ||
		vendor == "fortinet" || vendor == "palo alto networks":
		return devTypeFirewall
	case anyOf("access point", "wireless", "wlan", "unifi ap", " ap "):
		return devTypeAP
	case anyOf("smartups", "powerware", "uninterruptible") || word("ups") || vendor == "apc":
		return devTypeUPS
	case anyOf("camera", "axis ", "hikvision") || word("nvr"):
		return devTypeCamera
	case anyOf("diskstation", "readynas", "freenas", "turbonas", "synology", "qnap", "truenas") || word("nas") || vendor == "synology" || vendor == "qnap":
		return devTypeNAS
	case anyOf("switch", "catalyst", "procurve", "arubaos-cx", "edgeswitch"):
		return devTypeSwitch
	case anyOf("router", "routeros", "edgerouter", "ios xr", "junos"):
		return devTypeRouter
	// sysServices: bit 3 (4) internet/routing, bit 2 (2) datalink/bridging.
	case d.Services&4 != 0 && d.Services&64 == 0:
		return devTypeRouter
	case d.Services&2 != 0 && d.Services&64 == 0:
		return devTypeSwitch
	case anyOf("linux", "windows", "freebsd", "darwin") || d.Services&64 != 0:
		return devTypeHost
	}
	return devTypeOther
}

// surveyDeviceKey is how a device is remembered: by MAC when one is known,
// otherwise by address until the MAC is learned.
func surveyDeviceKey(d proto.NetSurveyDevice) string {
	if d.MAC != "" {
		return d.MAC
	}
	return "ip:" + d.IP
}

// maxSurveyDevices is how many devices one run's report may add.
const maxSurveyDevices = 2048

// surveyReportOutcome decides a run's status from its report and which
// devices to keep. Every device must lie inside the subnets the run was
// sent with: the endpoint scopes its probes, and the server does not take
// its word for it. Devices with no address (Profinet on layer 2) need a MAC.
// dropped counts the answers that fail this; a device that answered twice,
// such as a router with two addresses, is no such answer.
func surveyReportOutcome(run store.NetworkSurveyRun, rep proto.NetSurveyReport) (status, detail string, keep []proto.NetSurveyDevice, dropped int) {
	var prefixes []netip.Prefix
	for _, s := range run.Subnets {
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p.Masked())
		}
	}
	inScope := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		for _, p := range prefixes {
			if p.Contains(a.Unmap()) {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	repeated, overLimit := 0, 0
	for _, d := range rep.Devices {
		d.MAC = strings.ToLower(strings.TrimSpace(d.MAC))
		if _, err := netip.ParseAddr(d.IP); d.IP != "" && err != nil {
			dropped++
			continue
		}
		if (d.IP != "" && !inScope(d.IP)) || (d.IP == "" && d.MAC == "") {
			dropped++
			continue
		}
		k := surveyDeviceKey(d)
		if seen[k] {
			repeated++
			continue
		}
		if len(keep) >= maxSurveyDevices {
			overLimit++
			continue
		}
		seen[k] = true
		keep = append(keep, d)
	}

	var notes []string
	if len(rep.Refused) > 0 {
		var s []string
		for _, r := range rep.Refused {
			s = append(s, r.Subnet+" ("+r.Reason+")")
		}
		notes = append(notes, "refused "+strings.Join(s, ", "))
	}
	for _, u := range rep.Unsupported {
		notes = append(notes, u.Protocol+" not run: "+u.Reason)
	}
	if dropped > 0 {
		notes = append(notes, itoaInt(dropped)+" answer(s) outside the survey's subnets were discarded")
	}
	if repeated > 0 {
		notes = append(notes, itoaInt(repeated)+" more answer(s) came from devices already listed and were left out")
	}
	if overLimit > 0 {
		notes = append(notes, itoaInt(overLimit)+" device(s) beyond the first "+itoaInt(maxSurveyDevices)+" were left out")
	}
	switch {
	case rep.Error != "" && len(rep.Refused) > 0 && rep.HostsPlanned == 0:
		status = "refused"
		notes = append([]string{rep.Error}, notes...)
	case rep.Error != "" && len(keep) == 0:
		status = "failed"
		notes = append([]string{rep.Error}, notes...)
	case rep.Cancelled:
		status = "cancelled"
	case rep.TimedOut:
		status = "timed_out"
		notes = append([]string{"the run's time budget ended it; what it found so far is kept"}, notes...)
	default:
		status = "succeeded"
	}
	return status, safeTruncate(strings.Join(notes, "; "), 2000), keep, dropped
}

// joinPartialDevices adds the devices a run was still reading when it was cut
// short to the finished ones, and says which addresses they are. What such an
// answer adds to a device that another protocol finished goes into that one.
func joinPartialDevices(rep *proto.NetSurveyReport) map[string]bool {
	at := map[string]int{}
	for i, d := range rep.Devices {
		if d.IP != "" {
			at[d.IP] = i
		}
	}
	partial := map[string]bool{}
	for _, p := range rep.Partial {
		if i, ok := at[p.IP]; ok {
			rep.Devices[i] = fillSurveyDevice(rep.Devices[i], p)
		} else if p.IP != "" {
			at[p.IP] = len(rep.Devices)
			rep.Devices = append(rep.Devices, p)
			partial[p.IP] = true
		}
	}
	return partial
}

// keepKnownDetails completes devices from a run that was cut short with what
// is stored about them: what such a run did not report it may not have asked.
// An answer that was itself cut short changes nothing that is known.
func keepKnownDetails(devs []proto.NetSurveyDevice, partial map[string]bool, stored []store.NetworkSurveyDevice) {
	byKey := make(map[string]store.NetworkSurveyDevice, len(stored))
	for _, sd := range stored {
		byKey[sd.Key] = sd
	}
	for i, d := range devs {
		sd, ok := byKey[surveyDeviceKey(d)]
		if !ok {
			sd, ok = byKey["ip:"+d.IP]
		}
		var known proto.NetSurveyDevice
		if !ok || json.Unmarshal(sd.Device, &known) != nil {
			continue
		}
		if sd.MAC == "" && known.Name != "" && d.Name != "" && known.Name != d.Name {
			continue // only the address is the same: this may be another device
		}
		if partial[d.IP] {
			known.IP, known.MAC = d.IP, firstNonEmpty(d.MAC, known.MAC)
			devs[i] = fillSurveyDevice(known, d)
		} else {
			devs[i] = fillSurveyDevice(d, known)
		}
	}
}

// fillSurveyDevice gives d the fields it lacks from other. Empty fields are
// not in a device's JSON, so the fields need no list here.
func fillSurveyDevice(d, other proto.NetSurveyDevice) proto.NetSurveyDevice {
	fields := map[string]json.RawMessage{}
	for _, v := range []proto.NetSurveyDevice{other, d} {
		raw, err := json.Marshal(v)
		if err != nil || json.Unmarshal(raw, &fields) != nil {
			return d
		}
	}
	raw, err := json.Marshal(fields)
	var out proto.NetSurveyDevice
	if err != nil || json.Unmarshal(raw, &out) != nil {
		return d
	}
	out.Protocols = slices.Clone(d.Protocols)
	for _, p := range other.Protocols {
		if !slices.Contains(out.Protocols, p) {
			out.Protocols = append(out.Protocols, p)
		}
	}
	return out
}

// markSurveyBaseline marks the devices found on networks the survey had not
// looked at before this run: they were there already, so the first look at a
// network records them quietly. earlier are the survey's runs that had
// finished looking when this one started. A subnet a run was refused does not count
// as looked at. A device with no address answered on the endpoint's own link,
// so only an earlier run from the same endpoint had looked there. A run that
// was cut short looked at the addresses it reached, and not at layer 2.
func markSurveyBaseline(devs []store.NetworkSurveyDevice, run store.NetworkSurveyRun, earlier []store.NetworkSurveyRun) {
	type look struct {
		subnet netip.Prefix
		upTo   netip.Addr // not valid: all of it, and layer 2
	}
	var looked []look
	sameEndpoint := false
	for _, e := range earlier {
		var sum struct {
			Refused []proto.NetSurveyRefusal `json:"refused"`
			Reached string                   `json:"reached"`
		}
		_ = json.Unmarshal(e.Summary, &sum)
		upTo, _ := netip.ParseAddr(sum.Reached)
		sameEndpoint = sameEndpoint || e.AgentID == run.AgentID && !upTo.IsValid()
		refused := map[string]bool{}
		for _, r := range sum.Refused {
			refused[r.Subnet] = true
		}
		for _, raw := range e.Subnets {
			if p, err := netip.ParsePrefix(raw); err == nil && !refused[raw] {
				looked = append(looked, look{p.Masked(), upTo})
			}
		}
	}
	for i := range devs {
		known := sameEndpoint
		if ip, err := netip.ParseAddr(devs[i].IP); err == nil {
			ip = ip.Unmap()
			var d proto.NetSurveyDevice
			_ = json.Unmarshal(devs[i].Device, &d)
			layer2 := len(d.Protocols) == 1 && d.Protocols[0] == proto.NetSurveyProfinet
			known = slices.ContainsFunc(looked, func(l look) bool {
				return l.subnet.Contains(ip) && (!l.upTo.IsValid() || !layer2 && !l.upTo.Less(ip))
			})
		}
		devs[i].Baseline = !known
	}
}

// discoveredSurvey is what surveys learned about a Discover device.
type discoveredSurvey struct {
	proto.NetSurveyDevice
	// SurveyedBy is the hostname of the endpoint whose survey last saw it.
	SurveyedBy   string    `json:"surveyed_by"`
	SurveyedByID string    `json:"surveyed_by_id"`
	SurveyID     string    `json:"survey_id"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

// mergeSurveyDevices folds survey results into Discover's device list:
// by MAC first, then by address for a device whose MAC the survey did not
// learn. A device no neighbour table lists is added, marked as surveyed.
func mergeSurveyDevices(hosts []discoveredHost, devs []store.NetworkSurveyDevice, hostnames, managedByIP map[string]string) []discoveredHost {
	byMAC := map[string]int{}
	byIP := map[string]int{}
	for i, h := range hosts {
		if h.MAC != "" {
			byMAC[strings.ToLower(h.MAC)] = i
		}
		if h.IP != "" {
			if _, dup := byIP[h.IP]; !dup || !h.Absent {
				byIP[h.IP] = i
			}
		}
	}
	// Newest first, so a device two surveys saw takes the latest answer.
	sort.SliceStable(devs, func(i, j int) bool { return devs[i].LastSeen.After(devs[j].LastSeen) })
	for _, sd := range devs {
		var d proto.NetSurveyDevice
		if json.Unmarshal(sd.Device, &d) != nil {
			continue
		}
		info := &discoveredSurvey{NetSurveyDevice: d, SurveyedBy: firstNonEmpty(hostnames[sd.AgentID], sd.AgentID), SurveyedByID: sd.AgentID,
			SurveyID: sd.SurveyID, FirstSeen: sd.FirstSeen, LastSeen: sd.LastSeen}
		idx, ok := -1, false
		if sd.MAC != "" {
			idx, ok = byMAC[sd.MAC]
		}
		if !ok && sd.IP != "" {
			if i, found := byIP[sd.IP]; found && (hosts[i].MAC == "" || sd.MAC == "" || strings.EqualFold(hosts[i].MAC, sd.MAC)) {
				idx, ok = i, true
			}
		}
		if ok {
			if hosts[idx].Survey != nil {
				continue // a newer survey answer is already attached
			}
			hosts[idx].Survey = info
			hosts[idx].DeviceType = sd.DeviceType
			if hosts[idx].Vendor == "" || hosts[idx].Vendor == "randomized MAC" {
				hosts[idx].Vendor = d.Vendor
			}
			continue
		}
		h := discoveredHost{IP: sd.IP, MAC: sd.MAC, Vendor: firstNonEmpty(d.Vendor, vendorForMAC(sd.MAC)),
			Subnet: subnetOf(sd.IP), LastSeen: sd.LastSeen, Surveyed: true, Survey: info, DeviceType: sd.DeviceType,
			Key: sd.Key, Label: sd.Label, Ignored: sd.Ignored, FirstSeen: &info.FirstSeen,
			New: !sd.Baseline && time.Since(sd.FirstSeen) < discoverNewFor}
		h.SeenBy = appendUnique(nil, info.SurveyedBy)
		h.SeenCount = len(h.SeenBy)
		if agentID, managed := managedByIP[sd.IP]; managed && sd.IP != "" {
			h.Managed, h.AgentID, h.Hostname = true, agentID, hostnames[agentID]
		}
		hosts = append(hosts, h)
		if sd.MAC != "" {
			byMAC[sd.MAC] = len(hosts) - 1
		}
		if sd.IP != "" {
			byIP[sd.IP] = len(hosts) - 1
		}
	}
	return hosts
}
