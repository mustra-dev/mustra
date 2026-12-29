package agent

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

const newServiceRule = `title: Service from a temporary folder
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: Service Control Manager
    EventID: 7045
    ImagePath|contains: \Temp\
  condition: selection
`

const auditRule = `title: Download with wget
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: EXECVE
    a0|endswith: wget
  condition: selection
`

func packLogRules(t *testing.T, rules ...proto.LogRule) proto.LogFollowConfig {
	t.Helper()
	raw, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(raw)
	z.Close()
	return proto.LogFollowConfig{Revision: "r1", Rules: b.Bytes()}
}

func TestLogRules(t *testing.T) {
	c := packLogRules(t, proto.LogRule{Name: "service", Source: newServiceRule}, proto.LogRule{Name: "wget", Source: auditRule},
		proto.LogRule{Name: "future", Source: strings.Replace(auditRule, "auditd", "journal", 1)},
		proto.LogRule{Name: "any", Source: strings.Replace(newServiceRule, "    EventID: 7045\n", "", 1)})
	rules, err := readLogRules(c)
	if err != nil || len(rules) != 4 {
		t.Fatalf("%v %v", rules, err)
	}
	win, bad := compileLogRules(rules[:3], "windows")
	if len(win) != 1 || !maps.Equal(win["System"].ids, map[string]bool{"7045": true}) || len(bad) != 1 || bad["future"] == "" {
		t.Fatalf("%v %v", win, bad)
	}
	lin, _ := compileLogRules(rules, "linux")
	if len(lin) != 1 || lin[sigma.Auditd] == nil {
		t.Errorf("%v", lin)
	}
	// One rule about any event of a log has it all read.
	if all, _ := compileLogRules(rules, "windows"); all["System"].ids != nil {
		t.Errorf("%v", all["System"].ids)
	}
	if _, err := readLogRules(proto.LogFollowConfig{Rules: []byte("x")}); err == nil {
		t.Error("read rubbish")
	}
}

func TestLogFollowProblems(t *testing.T) {
	l := newLogFollow()
	l.set(proto.LogFollowConfig{Revision: "r2"})
	if l.problem("r1", "System", "of an older set") || l.problem("r2", "System", "") || !l.problem("r2", "System", "gone") || l.problem("r2", "System", "gone") {
		t.Error("news is not told from what is known")
	}
	if st := l.status(); st.Revision != "r2" || st.Problems["System"] != "gone" {
		t.Errorf("%+v", st)
	}
	if !l.problem("r2", "System", "") || len(l.status().Problems) != 0 {
		t.Error("the problem stayed")
	}
}

const serviceEvent = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID><Version>0</Version><Level>4</Level><TimeCreated SystemTime='2026-12-01T10:00:00.1234567Z'/><EventRecordID>99</EventRecordID><Channel>System</Channel><Computer>pc1.example.com</Computer></System><EventData><Data Name='ServiceName'>upd</Data><Data Name='ImagePath'>C:\Windows\Temp\upd.exe</Data></EventData></Event>`

func TestWindowsLogFields(t *testing.T) {
	e, err := parseEventXML(serviceEvent)
	if err != nil {
		t.Fatal(err)
	}
	f := windowsLogFields(e)
	want := map[string]string{"EventID": "7045", "Channel": "System", "Provider_Name": "Service Control Manager", "Computer": "pc1.example.com", "Level": "4",
		"ServiceName": "upd", "ImagePath": `C:\Windows\Temp\upd.exe`}
	if !maps.Equal(f, want) {
		t.Errorf("%v", f)
	}
	set, _ := compileLogRules([]proto.LogRule{{Name: "s", Source: newServiceRule}}, "windows")
	if !set["System"].match(sigma.Event{Kind: sigma.KindLog, Op: "System", OS: "windows", Fields: f}) {
		t.Error("the rule does not match")
	}
	if s := logSummary("System", f); s != `System 7045: ImagePath=C:\Windows\Temp\upd.exe, ServiceName=upd` {
		t.Errorf("summary %q", s)
	}

	user := strings.Replace(serviceEvent, serviceEvent[strings.Index(serviceEvent, "<EventData>"):strings.Index(serviceEvent, "</Event>")],
		`<UserData><EventXML xmlns='Event_NS'><User>CORP\ann</User><Address>10.0.0.4</Address></EventXML></UserData>`, 1)
	if e, err = parseEventXML(user); err != nil || e.Data["User"] != `CORP\ann` || e.Data["Address"] != "10.0.0.4" {
		t.Errorf("user data: %v %v", e.Data, err)
	}
	classic := strings.Replace(serviceEvent, "<Data Name='ServiceName'>upd</Data><Data Name='ImagePath'>", "<Data>first</Data><Data>", 1)
	if e, err = parseEventXML(classic); err != nil || windowsLogFields(e)["Data"] != "first\nC:\\Windows\\Temp\\upd.exe" {
		t.Errorf("unnamed data: %v %v", windowsLogFields(e), err)
	}
}

// A character XML does not allow must not hide an event.
func TestEventWithControlCharacters(t *testing.T) {
	for _, bad := range []string{"\x01", "&#1;", "&#x1F;", "&#xD800;", "&#99999999999;"} {
		e, err := parseEventXML(strings.Replace(serviceEvent, ">upd<", ">a"+bad+"b&#38;&#x26;&#038;<", 1))
		if err != nil || e.Data["ServiceName"] != "a\uFFFDb&&&" {
			t.Errorf("%q: %q %v", bad, e.Data["ServiceName"], err)
		}
	}
}

func TestEventQuery(t *testing.T) {
	if q := eventQuery("System", nil); q != "*" {
		t.Error(q)
	}
	if q := eventQuery("System", map[string]bool{"7045": true, "104": true}); q != "*[System[(EventID=104 or EventID=7045)]]" {
		t.Error(q)
	}
	ids := map[string]bool{}
	for i := range 45 {
		ids[fmt.Sprint(1000+i)] = true
	}
	q := eventQuery("A & B/Operational", ids)
	if strings.Count(q, "<Select Path=\"A &amp; B/Operational\">") != 3 || strings.Count(q, "EventID=") != 45 {
		t.Error(q)
	}
}

func TestAuditRecords(t *testing.T) {
	for _, c := range []struct {
		line string
		want map[string]string
	}{
		{`type=EXECVE msg=audit(1700000000.123:456): argc=3 a0="wget" a1=2F746D702F612062 a2="-q"`,
			map[string]string{"type": "EXECVE", "argc": "3", "a0": "wget", "a1": "/tmp/a b", "a2": "-q"}},
		{`node=web1 type=SYSCALL msg=audit(1700000000.123:456): arch=c000003e syscall=59 success=yes exit=0 a0=55D0 a1=10 comm="wget" exe="/usr/bin/wget" key=(null)` + "\x1d" + `ARCH=x86_64 SYSCALL=execve AUID="ann"`,
			map[string]string{"type": "SYSCALL", "arch": "c000003e", "syscall": "59", "success": "yes", "exit": "0", "a0": "55D0", "a1": "10", "comm": "wget", "exe": "/usr/bin/wget", "key": "(null)", "ARCH": "x86_64", "SYSCALL": "execve", "AUID": "ann"}},
		{`type=USER_AUTH msg=audit(1700000000.123:456): pid=9 uid=0 msg='op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=10.0.0.4 res=failed'` + "\x1d" + `UID="root"`,
			map[string]string{"type": "USER_AUTH", "pid": "9", "uid": "0", "op": "PAM:authentication", "acct": "root", "exe": "/usr/sbin/sshd", "hostname": "10.0.0.4", "res": "failed", "UID": "root",
				"msg": `op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=10.0.0.4 res=failed`}},
		{`type=PROCTITLE msg=audit(1700000000.123:456): proctitle=6C73002D6C61`, map[string]string{"type": "PROCTITLE", "proctitle": "ls -la"}},
		{`type=AVC msg=audit(1700000000.123:456): avc:  denied  { read } for  pid=7 comm="x" name="shadow"`, map[string]string{"type": "AVC", "pid": "7", "comm": "x", "name": "shadow"}},
	} {
		rec, ok := parseAuditRecord(c.line, nil)
		if !ok || !maps.Equal(rec.Fields, c.want) || !rec.At.Equal(time.UnixMilli(1700000000123)) {
			t.Errorf("%s\n got %v %v %v\nwant %v", c.line, ok, rec.At, rec.Fields, c.want)
		}
		if _, ok := parseAuditRecord(c.line, map[string]bool{"CWD": true}); ok {
			t.Errorf("read a record nobody asked for: %s", c.line)
		}
		if _, ok := parseAuditRecord(c.line, map[string]bool{c.want["type"]: true}); !ok {
			t.Errorf("passed over: %s", c.line)
		}
	}
	for _, bad := range []string{"", "type=", "type=X msg=audit(", "x y z", "type=X msg=audit(a.b:c): d=e"} {
		if _, ok := parseAuditRecord(bad, nil); ok {
			t.Errorf("read %q", bad)
		}
	}
}

func FuzzAuditRecord(f *testing.F) {
	f.Add(`type=USER_AUTH msg=audit(1700000000.123:456): pid=9 msg='op=PAM acct="root" res=failed'` + "\x1d" + `UID="root"`)
	f.Add(`node=a type=EXECVE msg=audit(1.2:3): argc=1 a0=2F74 a1="x`)
	f.Fuzz(func(t *testing.T, line string) { parseAuditRecord(line, nil) })
}

func TestClipFields(t *testing.T) {
	in := map[string]string{"EventID": "4104", "Path": "x", "ScriptBlockText": strings.Repeat("é", maxLogEvent)}
	out := clipFields(in)
	if out["EventID"] != "4104" || out["Path"] != "x" || len(out["ScriptBlockText"]) < maxLogEvent/2 || len(out["ScriptBlockText"]) > maxLogEvent ||
		strings.Trim(out["ScriptBlockText"], "é") != "" {
		t.Errorf("%d %q", len(out["ScriptBlockText"]), out["ScriptBlockText"][len(out["ScriptBlockText"])-4:])
	}
}

// A flood of log events takes no room from the other kinds, and the other
// way round.
func TestLogEventsHaveTheirOwnRoom(t *testing.T) {
	r := &recorder{pending: map[string]*proto.RecorderEvent{}}
	for i := range maxLogEvents + 50 {
		r.record(proto.RecorderEvent{Kind: "log", Op: "System", Summary: "same", Fields: map[string]string{"n": fmt.Sprint(i)}})
	}
	r.record(proto.RecorderEvent{Kind: "log", Op: "System", Summary: "same", Fields: map[string]string{"n": "0"}})
	for i := range maxRecorderPerBatch + 7 {
		r.record(proto.RecorderEvent{Kind: "dns", Summary: fmt.Sprint(i)})
	}
	if len(r.pending) != maxLogEvents+maxRecorderPerBatch || r.suppressedByKind["log"] != 50 || r.suppressedByKind["dns"] != 7 {
		t.Errorf("%d pending, %v left out", len(r.pending), r.suppressedByKind)
	}
	if !slices.ContainsFunc(r.order, func(k string) bool { return r.pending[k].Count == 2 }) {
		t.Error("two equal events were not joined")
	}
}

func TestAuditJoin(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var got []map[string]string
	j := &auditJoiner{types: map[string]bool{"EXECVE": true}, handle: func(r auditRecord) { got = append(got, r.Fields) }}
	add := func(lines ...string) {
		for _, l := range lines {
			j.add(l, now)
		}
	}
	// Two events whose records are mixed, and one no rule is about.
	add(`type=SYSCALL msg=audit(1.5:10): syscall=59 a0=55d0 auid=1000 exe="/usr/bin/wget"`,
		`type=SYSCALL msg=audit(1.5:11): syscall=59 auid=0 exe="/bin/sh"`,
		`node=web1 type=EXECVE msg=audit(1.5:10): argc=2 a0="wget" a1="x"`,
		`type=EXECVE msg=audit(1.5:11): argc=1 a0="sh"`,
		`type=CWD msg=audit(1.5:10): cwd="/tmp"`,
		`type=SYSCALL msg=audit(1.5:12): syscall=2`,
		`type=EOE msg=audit(1.5:10): `, `no record`, `type=X`)
	j.flush(now.Add(auditSettle / 2))
	if len(got) != 0 {
		t.Fatalf("too soon: %v", got)
	}
	j.flush(now.Add(auditSettle))
	want := []map[string]string{
		{"type": "EXECVE", "argc": "2", "a0": "wget", "a1": "x", "SYSCALL.syscall": "59", "SYSCALL.a0": "55d0", "SYSCALL.auid": "1000", "SYSCALL.exe": "/usr/bin/wget", "CWD.cwd": "/tmp"},
		{"type": "EXECVE", "argc": "1", "a0": "sh", "SYSCALL.syscall": "59", "SYSCALL.auid": "0", "SYSCALL.exe": "/bin/sh"},
	}
	if len(got) != 2 || !maps.Equal(got[0], want[0]) || !maps.Equal(got[1], want[1]) || len(j.events) != 0 || len(j.order) != 0 {
		t.Fatalf("got %v, open %v", got, j.order)
	}
	// More events than are kept open: the oldest are handed on early.
	got = nil
	for i := range auditMaxOpen + 3 {
		add(fmt.Sprintf(`type=EXECVE msg=audit(2.0:%d): a0="%d"`, i, i))
	}
	if len(got) != 3 || got[0]["a0"] != "0" || len(j.events) != auditMaxOpen {
		t.Fatalf("%d handed on, %d open", len(got), len(j.events))
	}
	// Any record, when a rule names no type; its own fields once.
	got = nil
	j = &auditJoiner{handle: j.handle}
	add(`type=SYSCALL msg=audit(3.0:1): exe="/bin/ls"`)
	j.flush(now.Add(auditSettle))
	if len(got) != 1 || !maps.Equal(got[0], map[string]string{"type": "SYSCALL", "exe": "/bin/ls"}) {
		t.Fatal(got)
	}
}
