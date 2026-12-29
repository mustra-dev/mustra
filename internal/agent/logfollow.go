package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

// Event-log rules, endpoint half.
//
// Windows event logs, auditd and the Linux system log hold far more than is worth sending, some of
// it private. So the server sends its Sigma rules about them (the
// "follow_logs" command), and the agent opens only the logs those rules name,
// for the event IDs they can match, evaluates the rules here and sends the
// events that match one. The server evaluates them again: it knows which
// rules are enabled now, and counts for those about several events.
//
// The set is kept across restarts, and what the agent runs with is in every
// facts message, with the channels it could not open.

type logFollow struct {
	mu       sync.Mutex
	config   proto.LogFollowConfig
	problems map[string]string
	changed  chan struct{} // the config is another one
}

func newLogFollow() *logFollow { return &logFollow{changed: make(chan struct{}, 1)} }

func (l *logFollow) set(c proto.LogFollowConfig) {
	l.mu.Lock()
	l.config, l.problems = c, nil
	l.mu.Unlock()
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

func (l *logFollow) current() proto.LogFollowConfig {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.config
}

func (l *logFollow) status() *proto.LogFollowStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	return &proto.LogFollowStatus{Revision: l.config.Revision, Problems: maps.Clone(l.problems)}
}

// maxLogProblems bounds what goes out with every facts message.
const maxLogProblems = 50

// problem records what is wrong with a channel or rule of a config, or with
// an empty text that nothing is. It reports whether that is news.
func (l *logFollow) problem(revision, about, what string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	old, had := l.problems[about]
	switch {
	case l.config.Revision != revision || old == what:
		return false
	case what == "":
		delete(l.problems, about)
		return true
	case !had && len(l.problems) >= maxLogProblems:
		return false
	}
	if l.problems == nil {
		l.problems = map[string]string{}
	}
	l.problems[about] = truncate(what, 300)
	return true
}

func (a *Agent) loadLogFollow() {
	raw, err := a.store.LoadLogFollow()
	if err != nil || len(raw) == 0 {
		return
	}
	var c proto.LogFollowConfig
	if json.Unmarshal(raw, &c) == nil {
		a.logs.set(c)
	}
}

// applyLogFollow is the "follow_logs" command.
func (a *Agent) applyLogFollow(ctx context.Context, c proto.LogFollowConfig) error {
	if _, err := readLogRules(c); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := a.store.SaveLogFollow(raw); err != nil {
		return err
	}
	a.logs.set(c)
	go a.sendFacts(context.WithoutCancel(ctx))
	return nil
}

// maxLogRules bounds the rules once unpacked.
const maxLogRules = 16 << 20

func readLogRules(c proto.LogFollowConfig) ([]proto.LogRule, error) {
	if len(c.Rules) == 0 {
		return nil, nil
	}
	z, err := gzip.NewReader(bytes.NewReader(c.Rules))
	if err != nil {
		return nil, fmt.Errorf("read the event-log rules: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(z, maxLogRules+1))
	if err != nil {
		return nil, fmt.Errorf("read the event-log rules: %w", err)
	}
	if len(raw) > maxLogRules {
		return nil, errors.New("the event-log rules are too large")
	}
	var rules []proto.LogRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("read the event-log rules: %w", err)
	}
	return rules, nil
}

// logSet is the rules by the channel they read.
type logSet map[string]*channelRules

type channelRules struct {
	rules []*sigma.Rule
	ids   map[string]bool // the only event IDs or record types; nil is all
}

// compileLogRules sorts the rules that can match on an operating system. The
// second result is why some were left out, by name.
func compileLogRules(rules []proto.LogRule, os string) (logSet, map[string]string) {
	set, bad := logSet{}, map[string]string{}
	for _, lr := range rules {
		parsed, errs := sigma.Parse(lr.Source)
		if len(errs) > 0 {
			bad[lr.Name] = "this agent does not support the rule: " + errs[0].Msg
			continue
		}
		for _, p := range parsed {
			for _, part := range p.Parts() {
				if !part.OnProduct(os) {
					continue
				}
				for _, need := range part.Logs() {
					set.add(need, part)
				}
			}
		}
	}
	return set, bad
}

func (s logSet) add(need sigma.LogNeed, rule *sigma.Rule) {
	c := s[need.Channel]
	if c == nil {
		c = &channelRules{ids: map[string]bool{}}
		s[need.Channel] = c
	}
	c.rules = append(c.rules, rule)
	switch {
	case len(need.IDs) == 0:
		c.ids = nil
	case c.ids != nil:
		for _, id := range need.IDs {
			c.ids[id] = true
		}
	}
}

func (c *channelRules) match(ev sigma.Event) bool {
	return slices.ContainsFunc(c.rules, func(r *sigma.Rule) bool { return r.Match(ev) })
}

// followLogs keeps the logs open that the current rules need.
func (r *recorder) followLogs(ctx context.Context) {
	stop := func() {}
	defer func() { stop() }()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.agent.logs.changed:
		}
		stop()
		fctx, cancel := context.WithCancel(ctx)
		stop = cancel
		c := r.agent.logs.current()
		rules, err := readLogRules(c)
		if err != nil {
			r.agent.logger.Warn("event-log rules ignored", "error", err)
			continue
		}
		set, bad := compileLogRules(rules, recorderOS)
		report := false
		for name, why := range bad {
			report = r.agent.logs.problem(c.Revision, name, why) || report
		}
		r.agent.logger.Info("event-log rules applied", "revision", c.Revision, "rules", len(rules), "unsupported", len(bad), "logs", len(set))
		if report {
			go r.agent.sendFacts(ctx)
		}
		r.setSource(sigma.KindLog, logSources(set))
		for channel, cr := range set {
			l := &logReader{r: r, revision: c.Revision, channel: channel, rules: cr}
			go l.follow(fctx)
		}
	}
}

func logSources(set logSet) string {
	if len(set) == 0 {
		return "none"
	}
	if recorderOS == "windows" {
		return "winevent"
	}
	_, audit := set[sigma.Auditd]
	switch {
	case !audit:
		return "syslog"
	case len(set) == 1:
		return "auditd"
	}
	return "auditd, syslog"
}

// logReader follows one log for the rules about it. follow is the
// platform's.
type logReader struct {
	r                 *recorder
	revision, channel string
	rules             *channelRules
}

// state tells the server when the log could not be opened, or can be again.
func (l *logReader) state(ctx context.Context, err error) {
	what := ""
	if err != nil {
		what = err.Error()
	}
	if ctx.Err() == nil && l.r.agent.logs.problem(l.revision, l.channel, what) {
		go l.r.agent.sendFacts(context.WithoutCancel(ctx))
	}
}

// see sends an event on if a rule matches it.
func (l *logReader) see(ctx context.Context, at time.Time, fields map[string]string) {
	if ctx.Err() != nil || !l.rules.match(sigma.Event{Kind: sigma.KindLog, Op: l.channel, OS: recorderOS, Fields: fields}) {
		return
	}
	l.r.emit(proto.RecorderEvent{Kind: sigma.KindLog, Op: l.channel, At: at.UTC(), Fields: clipFields(fields), Summary: logSummary(l.channel, fields)})
}

// maxLogEvent is more than Windows lets one event hold.
const maxLogEvent = 96 << 10

// clipFields bounds the values of an event together, cutting the longest.
func clipFields(fields map[string]string) map[string]string {
	total := 0
	for k, v := range fields {
		total += len(k) + len(v)
	}
	if total <= maxLogEvent {
		return fields
	}
	names := slices.Collect(maps.Keys(fields))
	sort.Slice(names, func(i, j int) bool {
		if len(fields[names[i]]) != len(fields[names[j]]) {
			return len(fields[names[i]]) < len(fields[names[j]])
		}
		return names[i] < names[j]
	})
	out, room := map[string]string{}, maxLogEvent
	for i, k := range names {
		share := room/(len(names)-i) - len(k)
		if share <= 0 {
			continue
		}
		v := fields[k]
		if len(v) > share {
			v = v[:share]
			for len(v) > 0 && !utf8.ValidString(v[max(0, len(v)-utf8.UTFMax):]) && !utf8.RuneStart(fields[k][len(v)]) {
				v = v[:len(v)-1]
			}
		}
		out[k] = v
		room -= len(k) + len(v)
	}
	return out
}

// Fields that say little in a summary: every event has them, or (msg) they
// repeat the others.
var dullLogFields = map[string]bool{"EventID": true, "Channel": true, "Computer": true, "Level": true, "Provider_Name": true, "type": true, "msg": true}

// logSummary is the line people see: the event and its first values.
func logSummary(channel string, fields map[string]string) string {
	var b strings.Builder
	b.WriteString(channel)
	if msg := fields["message"]; msg != "" && fields["program"] != "" {
		b.WriteString(": ")
		if fields["program"] != channel {
			b.WriteString(truncate(fields["program"], 40) + ": ")
		}
		return b.String() + truncate(strings.Join(strings.Fields(truncate(msg, 1000)), " "), 300)
	}
	if id := fields["EventID"] + fields["type"]; id != "" {
		b.WriteString(" " + truncate(id, 40))
	}
	names := make([]string, 0, len(fields))
	for k, v := range fields {
		if !dullLogFields[k] && v != "" && v != "-" {
			names = append(names, k)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		// What comes from another record of an audit event goes last.
		if a, b := strings.Contains(names[i], "."), strings.Contains(names[j], "."); a != b {
			return b
		}
		return names[i] < names[j]
	})
	for i, k := range names {
		if b.Len() > 300 {
			b.WriteString(", …")
			break
		}
		b.WriteString(map[bool]string{true: ": ", false: ", "}[i == 0])
		b.WriteString(truncate(k, 40) + "=" + truncate(strings.Join(strings.Fields(truncate(fields[k], 400)), " "), 80))
	}
	return b.String()
}

// windowsLogFields are the values of an event by the names Sigma rules use.
func windowsLogFields(e winEvent) map[string]string {
	f := make(map[string]string, len(e.Data)+6)
	for k, v := range e.Data {
		f[k] = v
	}
	if len(e.Unnamed) > 0 {
		f["Data"] = strings.Join(e.Unnamed, "\n")
	}
	f["EventID"], f["Channel"], f["Provider_Name"], f["Computer"], f["Level"] = strconv.Itoa(e.ID), e.Channel, e.Provider, e.Computer, e.Level
	return f
}

// eventQuery selects events by ID. Windows refuses a selection with more
// than some twenty terms, but takes many selections.
func eventQuery(channel string, ids map[string]bool) string {
	const perSelect = 20
	if ids == nil {
		return "*"
	}
	terms := make([]string, 0, len(ids))
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		terms = append(terms, "EventID="+id)
	}
	if len(terms) <= perSelect {
		return "*[System[(" + strings.Join(terms, " or ") + ")]]"
	}
	var path, b strings.Builder
	_ = xml.EscapeText(&path, []byte(channel))
	fmt.Fprintf(&b, `<QueryList><Query Id="0" Path="%s">`, path.String())
	for part := range slices.Chunk(terms, perSelect) {
		fmt.Fprintf(&b, `<Select Path="%s">*[System[(%s)]]</Select>`, path.String(), strings.Join(part, " or "))
	}
	b.WriteString("</Query></QueryList>")
	return b.String()
}
