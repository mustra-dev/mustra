package agent

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// winEvent is the part of a rendered event the recorder reads.
type winEvent struct {
	ID     int
	Record int64
	At     time.Time
	Data   map[string]string
	// Values are all of them in order, for events whose data has no names.
	Values []string
	// Unnamed are those of Values without a name.
	Unnamed []string

	Channel, Provider, Computer, Level string
}

// parseEventXML reads the System and EventData parts of a rendered event.
func parseEventXML(s string) (winEvent, error) {
	var x struct {
		System struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			} `xml:"Provider"`
			Channel       string `xml:"Channel"`
			Computer      string `xml:"Computer"`
			Level         string `xml:"Level"`
			EventID       int    `xml:"EventID"`
			EventRecordID int64  `xml:"EventRecordID"`
			TimeCreated   struct {
				SystemTime string `xml:"SystemTime,attr"`
			} `xml:"TimeCreated"`
		} `xml:"System"`
		EventData struct {
			Data []struct {
				Name  string `xml:"Name,attr"`
				Value string `xml:",chardata"`
			} `xml:"Data"`
		} `xml:"EventData"`
		UserData xmlNode `xml:"UserData"`
	}
	if err := xml.Unmarshal([]byte(xmlSafe(s)), &x); err != nil {
		return winEvent{}, err
	}
	ev := winEvent{ID: x.System.EventID, Record: x.System.EventRecordID, Data: map[string]string{},
		Channel: x.System.Channel, Provider: x.System.Provider.Name, Computer: x.System.Computer, Level: x.System.Level}
	ev.At, _ = time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime)
	for _, d := range x.EventData.Data {
		v := strings.TrimSpace(d.Value)
		ev.Values = append(ev.Values, v)
		if d.Name != "" {
			ev.Data[d.Name] = v
		} else {
			ev.Unnamed = append(ev.Unnamed, v)
		}
	}
	x.UserData.leaves(ev.Data)
	return ev, nil
}

var charRef = regexp.MustCompile(`&#(x[0-9a-fA-F]+|[0-9]+);`)

// xmlSafe replaces characters XML does not allow. Windows writes them as they
// are, and an event must not go unseen because someone put one in a script.
func xmlSafe(s string) string {
	allowed := func(r rune) bool {
		return r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF
	}
	s = strings.Map(func(r rune) rune {
		if allowed(r) {
			return r
		}
		return '\uFFFD'
	}, s)
	return charRef.ReplaceAllStringFunc(s, func(ref string) string {
		n, err := strconv.ParseInt(strings.Replace(ref[2:len(ref)-1], "x", "0x", 1), 0, 32)
		if ref[2] != 'x' { // a leading zero does not make it octal
			n, err = strconv.ParseInt(ref[2:len(ref)-1], 10, 32)
		}
		if err != nil || !allowed(rune(n)) {
			return "\uFFFD"
		}
		return ref
	})
}

// xmlNode is any element. Some providers (AppLocker, Terminal Services, WMI)
// write their values as elements of their own under UserData.
type xmlNode struct {
	XMLName xml.Name
	Text    string    `xml:",chardata"`
	Nodes   []xmlNode `xml:",any"`
}

func (n xmlNode) leaves(into map[string]string) {
	for _, c := range n.Nodes {
		if len(c.Nodes) > 0 {
			c.leaves(into)
			continue
		}
		if _, dup := into[c.XMLName.Local]; !dup {
			into[c.XMLName.Local] = strings.TrimSpace(c.Text)
		}
	}
}

// dnsCacheKey is one cached name and record type.
type dnsCacheKey struct {
	Name string
	Type uint16
}

// joinAnswers renders a cached name's answers the way the console shows
// them, in the order the cache holds them.
func joinAnswers(a []string) string { return strings.Join(a, ", ") }

var logonTypes = map[string]string{"2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock", "8": "network-cleartext", "9": "new-credentials", "10": "remote-interactive", "11": "cached-interactive"}

func logonFromSecurity(id int, at, user, domain, typ, ip, procName, status, substatus, subject string) (proto.RecorderEvent, bool) {
	// Machine accounts and the pseudo-users that log on constantly are the
	// noise floor of a domain controller; the ones a person can use are
	// what the feed is for.
	if strings.HasSuffix(user, "$") || user == "" || user == "-" || strings.EqualFold(user, "ANONYMOUS LOGON") || strings.EqualFold(domain, "NT AUTHORITY") || strings.EqualFold(domain, "Window Manager") || strings.EqualFold(domain, "Font Driver Host") {
		return proto.RecorderEvent{}, false
	}
	if typ == "5" || typ == "0" { // service logons happen every few seconds
		return proto.RecorderEvent{}, false
	}
	t, _ := time.Parse(time.RFC3339Nano, at)
	ev := proto.RecorderEvent{Kind: "logon", At: t, User: user, Domain: domain, Source: ip, LogonType: typ, Process: procName}
	if name, ok := logonTypes[typ]; ok {
		ev.LogonType = name
	}
	if ip == "-" || ip == "" {
		ev.Source = "local"
	}
	switch id {
	case 4624:
		ev.Op = "success"
		ev.Summary = fmt.Sprintf("%s\\%s logged on (%s) from %s", domain, user, ev.LogonType, ev.Source)
	case 4625:
		ev.Op = "failure"
		ev.Reason = failureReason(status, substatus)
		ev.Summary = fmt.Sprintf("%s\\%s failed to log on (%s) from %s: %s", domain, user, ev.LogonType, ev.Source, ev.Reason)
	case 4648:
		ev.Op = "explicit"
		ev.Summary = fmt.Sprintf("%s used explicit credentials for %s\\%s", subject, domain, user)
	default:
		return ev, false
	}
	return ev, true
}

func failureReason(status, substatus string) string {
	codes := map[string]string{
		"0xc000006a": "bad password", "0xc0000064": "no such user", "0xc0000234": "account locked out",
		"0xc0000072": "account disabled", "0xc000006f": "outside logon hours", "0xc0000070": "workstation restriction",
		"0xc0000193": "account expired", "0xc0000071": "password expired", "0xc0000133": "clock skew", "0xc000015b": "logon type not granted",
	}
	for _, c := range []string{strings.ToLower(substatus), strings.ToLower(status)} {
		if v, ok := codes[c]; ok {
			return v
		}
	}
	return "status " + status
}

func eventFromSysmon(id int, at string, d map[string]string) (proto.RecorderEvent, bool) {
	t, _ := time.Parse(time.RFC3339Nano, at)
	image := d["Image"]
	proc := image
	if i := strings.LastIndex(image, `\`); i >= 0 {
		proc = image[i+1:]
	}
	switch id {
	case 12, 13, 14:
		op := map[string]string{"CreateKey": "create", "DeleteKey": "delete", "SetValue": "set", "DeleteValue": "delete", "RenameKey": "rename"}[d["EventType"]]
		if op == "" {
			op = strings.ToLower(d["EventType"])
		}
		key := d["TargetObject"]
		ev := proto.RecorderEvent{Kind: "registry", At: t, Op: op, Key: key, Data: truncate(d["Details"], 512), Process: proc, User: d["User"]}
		ev.Summary = fmt.Sprintf("%s %s %s", proc, op, key)
		if ev.Data != "" {
			ev.Summary += " = " + ev.Data
		}
		return ev, true
	case 22:
		ev := proto.RecorderEvent{Kind: "dns", At: t, Op: "query", Query: d["QueryName"], Answers: d["QueryResults"], Process: proc, User: d["User"]}
		ev.Summary = proc + " resolved " + d["QueryName"]
		return ev, true
	case 3:
		ev := proto.RecorderEvent{Kind: "network", At: t, Op: "connect", Process: proc, User: d["User"], Protocol: strings.ToLower(d["Protocol"]),
			LocalIP: d["SourceIp"], RemoteIP: d["DestinationIp"]}
		fmt.Sscanf(d["SourcePort"], "%d", &ev.LocalPort)
		fmt.Sscanf(d["DestinationPort"], "%d", &ev.RemotePort)
		if d["Initiated"] == "false" {
			ev.Op = "accept"
		}
		ev.Summary = fmt.Sprintf("%s -> %s:%s (%s)", proc, d["DestinationIp"], d["DestinationPort"], ev.Protocol)
		return ev, true
	}
	return proto.RecorderEvent{}, false
}
