package server

// ServiceNow CMDB as a Connect destination: every managed endpoint as a
// configuration item, through the instance and account of the ServiceNow
// integration (Administration → Integrations).
//
// Items go to the Identification and Reconciliation API, never to the CMDB
// tables: ServiceNow's own rules decide which existing item an endpoint is
// and whose value wins, so an endpoint another tool already discovered is
// updated rather than added again. mustra never deletes an item and never
// moves one to a more general or unrelated class.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	destinationCMDB = "servicenow_cmdb"
	// cmdbDataSource is the discovery source items are recorded under
	// unless the export names another. It has to be a choice of the
	// discovery_source field in ServiceNow.
	cmdbDataSource = "Mustra"
	cmdbBatch      = 25
	cmdbRunLimit   = 10 * time.Minute
)

// ServiceNow runs its identification rules on every item before it answers.
var cmdbClient = &http.Client{Timeout: time.Minute}

type cmdbSource struct {
	Name      string `json:"source_name"`
	NativeKey string `json:"source_native_key"`
	Recency   string `json:"source_recency_timestamp"`
}

type cmdbSettings struct {
	WithoutDowngrade bool `json:"updateWithoutDowngrade"`
	WithoutSwitch    bool `json:"updateWithoutSwitch"`
}

type cmdbItem struct {
	ClassName string            `json:"className"`
	Values    map[string]string `json:"values"`
	Source    cmdbSource        `json:"sys_object_source_info"`
	Settings  cmdbSettings      `json:"settings"`
}

// cmdbItems turns endpoints into configuration items, and names those left
// out because another endpoint has the same name: ServiceNow falls back to
// the name to identify a computer, and would make the two one item.
func cmdbItems(agents []store.AgentRecord, hw map[string]proto.HardwareInfo, source string) (items []cmdbItem, ambiguous []string) {
	names, online, serials := map[string]int{}, map[string]int{}, map[string]int{}
	var send []store.AgentRecord
	for _, a := range agents {
		// A container is not a machine of its own.
		if !a.Managed || a.Hostname == "" || hw[a.AgentID].Chassis == "container" {
			continue
		}
		send = append(send, a)
		n := strings.ToLower(a.Hostname)
		names[n]++
		if a.Online {
			online[n]++
		}
		serials[cmdbSerial(hw[a.AgentID])]++
	}
	for _, a := range send {
		n := strings.ToLower(a.Hostname)
		// A reinstalled machine leaves its old record behind for a while;
		// the one that is there is the machine.
		if names[n] > 1 && (online[n] != 1 || !a.Online) {
			if online[n] != 1 {
				ambiguous = append(ambiguous, a.Hostname)
			}
			continue
		}
		h := hw[a.AgentID]
		virtual := h.Chassis == "virtual" || virtualMachineVendor.MatchString(h.Manufacturer+" "+h.Model)
		v := map[string]string{"name": a.Hostname, "os": cmdbOS(a)}
		set := func(k, val string) {
			if val != "" && val != "0" {
				v[k] = val
			}
		}
		if virtual || h.Chassis != "" {
			v["virtual"] = fmt.Sprint(virtual)
		}
		set("os_version", a.PlatformVersion)
		set("ram", fmt.Sprint(a.MemTotalMB))
		set("cpu_core_count", fmt.Sprint(h.CPUCoresPhysical))
		set("ip_address", onlyIPv4(a.IPs))
		if sn := cmdbSerial(h); serials[sn] == 1 {
			set("serial_number", sn)
		}
		items = append(items, cmdbItem{ClassName: cmdbClass(a, h, virtual), Values: v,
			Settings: cmdbSettings{WithoutDowngrade: true, WithoutSwitch: true},
			Source:   cmdbSource{Name: source, NativeKey: a.AgentID, Recency: cmdbSeen(a).UTC().Format(time.DateTime)}})
	}
	return items, ambiguous
}

// cmdbSerial is the machine's serial number, or "" for what firmware says
// when nobody set one.
func cmdbSerial(h proto.HardwareInfo) string {
	sn := strings.TrimSpace(h.Serial)
	if placeholderSerials[strings.ToLower(sn)] {
		return ""
	}
	return sn
}

func cmdbSeen(a store.AgentRecord) time.Time {
	if a.LastHeartbeat != nil {
		return *a.LastHeartbeat
	}
	return a.FirstSeen
}

func cmdbOS(a store.AgentRecord) string {
	switch a.OS {
	case "windows":
		return firstNonEmpty(a.Platform, "Windows")
	case "darwin":
		return "macOS"
	case "linux":
		return strings.TrimSpace("Linux " + a.Platform)
	}
	return firstNonEmpty(a.Platform, a.OS)
}

// cmdbClass picks a server class for what is one, and the general computer
// class for the rest.
func cmdbClass(a store.AgentRecord, h proto.HardwareInfo, virtual bool) string {
	switch a.OS {
	case "windows":
		if strings.Contains(strings.ToLower(a.Platform), "server") {
			return "cmdb_ci_win_server"
		}
	case "linux":
		if virtual || h.Chassis == "" || h.Chassis == "server" {
			return "cmdb_ci_linux_server"
		}
	}
	return "cmdb_ci_computer"
}

// onlyIPv4 is the endpoint's IPv4 address when it has just one. With more,
// nothing says which is the one people reach it by.
func onlyIPv4(ips []string) string {
	found := ""
	for _, s := range ips {
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.Addr().String()
		}
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		if found != "" && found != ip.String() {
			return ""
		}
		found = ip.String()
	}
	return found
}

// cmdbAnswer is what the API answers: a result per item, tied to what was
// sent by input index. It answers 200 for items it refused.
type cmdbAnswer struct {
	Result struct {
		Items []struct {
			SysID        string `json:"sysId"`
			InputIndices []int  `json:"inputIndices"`
			ErrorCount   int    `json:"errorCount"`
			Errors       []struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			} `json:"errors"`
		} `json:"items"`
	} `json:"result"`
}

// sendCMDB sends one batch and returns why each refused item was refused,
// by its place in the batch.
func (c snowClient) sendCMDB(ctx context.Context, source string, batch []cmdbItem) (map[int]string, error) {
	u, err := url.Parse(strings.TrimRight(c.base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("the ServiceNow integration has no valid URL")
	}
	data, err := c.do(ctx, http.MethodPost, strings.TrimRight(c.base, "/")+"/api/now/identifyreconcile?"+
		url.Values{"sysparm_data_source": {source}}.Encode(), map[string]any{"items": batch, "relations": []any{}})
	if err != nil {
		return nil, err
	}
	var got cmdbAnswer
	if err := json.Unmarshal(data, &got); err != nil {
		return nil, fmt.Errorf("ServiceNow's answer could not be read: %w", err)
	}
	refused := map[int]string{}
	for i := range batch {
		refused[i] = "ServiceNow did not say what became of it"
	}
	for n, it := range got.Result.Items {
		at := it.InputIndices
		if len(at) == 0 {
			at = []int{n}
		}
		for _, i := range at {
			switch {
			case i < 0 || i >= len(batch):
			case it.ErrorCount == 0 && len(it.Errors) == 0 && snowSysIDRe.MatchString(it.SysID):
				delete(refused, i)
			case len(it.Errors) > 0:
				refused[i] = strings.TrimSpace(it.Errors[0].Error + " " + safeTruncate(it.Errors[0].Message, 200))
			default:
				refused[i] = "ServiceNow could not identify it"
			}
		}
	}
	return refused, nil
}

// cmdbIntegration is the only enabled ServiceNow integration.
func (s *Server) cmdbIntegration(ctx context.Context) (store.Integration, error) {
	list, err := s.store.ListIntegrations(ctx)
	if err != nil {
		return store.Integration{}, err
	}
	var found []store.Integration
	for _, in := range list {
		if in.Kind == "servicenow" && in.Enabled {
			found = append(found, in)
		}
	}
	switch len(found) {
	case 0:
		return store.Integration{}, errors.New("no ServiceNow integration is enabled (Administration → Integrations)")
	case 1:
		return found[0], nil
	}
	return store.Integration{}, fmt.Errorf("%d ServiceNow integrations are enabled; the CMDB export needs exactly one", len(found))
}

// exportCMDB sends the fleet and returns how many items ServiceNow took. The
// error also covers a run that took most of them: it names what was not.
func (s *Server) exportCMDB(ctx context.Context, cfg store.ExportConfig) (int, error) {
	in, err := s.cmdbIntegration(ctx)
	if err != nil {
		return 0, err
	}
	secret, err := s.integrationSecret(in)
	if err != nil {
		return 0, fmt.Errorf("the ServiceNow integration's credentials cannot be read: %w", err)
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return 0, err
	}
	rows, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorHardware))
	if err != nil {
		return 0, err
	}
	hw := map[string]proto.HardwareInfo{}
	for _, row := range rows {
		var h []proto.HardwareInfo
		if json.Unmarshal(row.Data, &h) == nil && len(h) > 0 {
			hw[row.AgentID] = h[0]
		}
	}
	source := firstNonEmpty(cfg.Target, cmdbDataSource)
	items, ambiguous := cmdbItems(agents, hw, source)
	user, pass, _ := strings.Cut(secret, ":")
	client := snowClient{base: in.Config["url"], user: user, pass: pass, client: cmdbClient}
	taken := 0
	var problems []string
	for start := 0; start < len(items); start += cmdbBatch {
		batch := items[start:min(start+cmdbBatch, len(items))]
		refused, err := client.sendCMDB(ctx, source, batch)
		if err != nil {
			_ = s.store.RecordIntegrationResult(ctx, in.ID, err)
			return taken, fmt.Errorf("stopped after %d of %d configuration items: %w", taken, len(items), err)
		}
		taken += len(batch) - len(refused)
		for i := range batch {
			if why, no := refused[i]; no {
				problems = append(problems, batch[i].Values["name"]+": "+why)
			}
		}
	}
	_ = s.store.RecordIntegrationResult(ctx, in.ID, nil)
	var said []string
	if len(problems) > 0 {
		said = append(said, fmt.Sprintf("ServiceNow refused %d of %d configuration items: %s", len(problems), len(items), firstFew(problems)))
	}
	if len(ambiguous) > 0 {
		said = append(said, fmt.Sprintf("%d endpoints share a name with another and were not sent: %s", len(ambiguous), firstFew(ambiguous)))
	}
	if len(said) > 0 {
		return taken, errors.New(strings.Join(said, ". "))
	}
	return taken, nil
}

// firstFew joins the first five, and says how many more there are.
func firstFew(all []string) string {
	if len(all) <= 5 {
		return strings.Join(all, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(all[:5], "; "), len(all)-5)
}
