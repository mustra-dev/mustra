package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The audit log: one place that answers "what happened, who did it, and
// to what".
//
// mustra already recorded actions in six different tables — deployments,
// shell commands, question history, integrity changes, catalog requests,
// agent actions. Each is right for its own module and useless for the
// question people actually ask after something goes wrong, which spans all
// of them. This is the spine: every significant action writes one event
// here as well, so there is a single chronological record to read, export,
// and ship to a SIEM.
//
// Writing to the module's own table *and* here is deliberate duplication.
// The module tables carry structure this cannot (per-device patch results,
// command output); this carries uniformity they cannot. Collapsing either
// into the other would lose something.

type auditEvent struct {
	Action   string         // "software.deploy", "shell.exec", "settings.update"
	Actor    string         // who
	Target   string         // what it acted on, in human terms
	AgentID  string         // when it concerns one endpoint
	Outcome  string         // "ok" | "failed" | "denied"
	Severity string         // "info" | "notice" | "warning"
	Detail   map[string]any // action-specific, kept small

	at time.Time // when it happened, for a forwarder that sends it later
}

// auditWriteLimit bounds one write, its retries included.
const auditWriteLimit = 15 * time.Second

// audit records one event. It never returns an error and never blocks the
// caller on storage: an action must not fail because its audit row could
// not be written, but a dropped write is logged loudly rather than
// swallowed — a silently incomplete audit log is worse than none.
func (s *Server) audit(ctx context.Context, ev auditEvent) {
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if ev.Outcome == "" {
		ev.Outcome = "ok"
	}
	detail := ""
	if len(ev.Detail) > 0 {
		if b, err := json.Marshal(ev.Detail); err == nil {
			detail = string(b)
		}
	}

	// The action has happened. That whoever asked for it has hung up since,
	// which ends the request's context, is no reason to leave it out.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteLimit)
	defer cancel()
	if s.store == nil {
		s.logger.Error("AUDIT WRITE FAILED — no store", "action", ev.Action, "actor", ev.Actor)
	} else if err := s.recordAudit(ctx, store.AuditEvent{
		Action: ev.Action, Actor: ev.Actor, Target: ev.Target, AgentID: ev.AgentID,
		Outcome: ev.Outcome, Severity: ev.Severity, Detail: detail,
	}); err != nil {
		s.logger.Error("AUDIT WRITE FAILED — this action is not in the audit log",
			"action", ev.Action, "actor", ev.Actor, "error", err)
	}

	// Also to the process log, so `docker logs` and anything tailing it
	// see the same events without needing database access.
	s.logger.Info("audit", "action", ev.Action, "actor", ev.Actor,
		"target", ev.Target, "outcome", ev.Outcome)

	s.forwardSyslog(ev, detail)
	s.emitEvent(integrationEvent{Type: "audit", Action: ev.Action, Actor: ev.Actor, Target: ev.Target, AgentID: ev.AgentID,
		Severity: ev.Severity, Outcome: ev.Outcome, Detail: ev.Detail})
}

// nameBefore is what a record to be deleted is called in the audit log: its
// name, its ID when it cannot be read, or "" when there is none.
func nameBefore[T any](r *http.Request, get func(context.Context, string) (*T, error), name func(*T) string) string {
	id := r.PathValue("id")
	now, err := get(r.Context(), id)
	if err != nil {
		return id
	}
	if now == nil {
		return ""
	}
	return cmp.Or(name(now), id)
}

// auditDeleted records a deletion, unless there was nothing to delete.
func (s *Server) auditDeleted(r *http.Request, action, name string) {
	if name == "" {
		return
	}
	s.audit(r.Context(), auditEvent{Action: action, Actor: auth.CurrentUser(r.Context()).Username, Target: name, Severity: "notice",
		Detail: map[string]any{"id": r.PathValue("id")}})
}

// auditStrict records an event and reports whether it reached the
// database. Privileged actions call it before doing anything: an action
// that leaves no audit row is refused rather than performed unrecorded.
func (s *Server) auditStrict(ctx context.Context, ev auditEvent) error {
	if s.store == nil {
		return fmt.Errorf("audit store unavailable")
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if ev.Outcome == "" {
		ev.Outcome = "ok"
	}
	detail := ""
	if len(ev.Detail) > 0 {
		if b, err := json.Marshal(ev.Detail); err == nil {
			detail = string(b)
		}
	}
	if err := s.recordAudit(ctx, store.AuditEvent{
		Action: ev.Action, Actor: ev.Actor, Target: ev.Target, AgentID: ev.AgentID,
		Outcome: ev.Outcome, Severity: ev.Severity, Detail: detail,
	}); err != nil {
		s.logger.Error("AUDIT WRITE FAILED — privileged action refused",
			"action", ev.Action, "actor", ev.Actor, "error", err)
		return err
	}
	s.logger.Info("audit", "action", ev.Action, "actor", ev.Actor,
		"target", ev.Target, "outcome", ev.Outcome)
	s.forwardSyslog(ev, detail)
	s.emitEvent(integrationEvent{Type: "audit", Action: ev.Action, Actor: ev.Actor, Target: ev.Target, AgentID: ev.AgentID,
		Severity: ev.Severity, Outcome: ev.Outcome, Detail: ev.Detail})
	return nil
}

// ---- live log level ----

// levelVar backs the runtime-adjustable log level. slog reads it on every
// call, so changing it takes effect immediately across every goroutine
// without restarting anything or rebuilding the logger.
var levelVar = new(slog.LevelVar)

// LogLevelVar exposes the level to the process's logger construction, so
// there is one variable the whole program shares rather than a copy per
// handler that would drift the moment the level changed.
func LogLevelVar() *slog.LevelVar { return levelVar }

// SetLogLevel applies a level by name, for start-up configuration.
func SetLogLevel(name string) { levelVar.Set(parseLevel(name)) }

func parseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func levelName(l slog.Level) string {
	switch {
	case l <= slog.LevelDebug:
		return "debug"
	case l <= slog.LevelInfo:
		return "info"
	case l <= slog.LevelWarn:
		return "warn"
	default:
		return "error"
	}
}

// ---- syslog / SIEM forwarding ----

// syslogSink streams audit events to a syslog collector as they happen.
//
// Distinct from a Connect export on purpose: an export is a scheduled
// batch of answers, this is a live tap on the event stream. A SIEM wants
// the second — an alert that arrives an hour later in a CSV is not an
// alert.
type syslogSink struct {
	// edit serialises reconfiguration: reading the current settings,
	// dialling a new target and swapping it in happen as one step, so two
	// saves cannot interleave. A save holds edit, not mu, across its dial,
	// so events keep flowing to the old connection while a new one is
	// tried.
	edit sync.Mutex

	mu      sync.RWMutex
	enabled bool
	target  string // as configured, scheme included: what is stored and shown
	network string // "udp" | "tcp"
	addr    string
	format  string // "rfc5424" | "cef" | "json"
	conn    net.Conn

	// retryAt is when a collector that could not be reached may be tried
	// again; conn is nil until then.
	retryAt time.Time

	// queue holds the events not sent yet, oldest first. One goroutine
	// sends them (sending says it runs), so nothing that is audited waits
	// for a collector and events stay in order. retry starts it again at
	// retryAt. dropped counts what a full queue lost since the last log line.
	queue   []queuedEvent
	lastSeq uint64
	sending bool
	retry   *time.Timer
	dropped int

	// dial connects to a collector; nil means dialSyslog. Tests replace it
	// to act while a dial is in progress.
	dial func(network, addr string) (net.Conn, error)
}

// syslogConfig is one complete forwarding configuration.
type syslogConfig struct {
	Enabled bool
	Target  string
	Format  string
}

// syslogChange is a checked syslogConfig, ready to apply. conn is the
// connection to swap in: freshly dialled, or nil to keep the current one
// when the target has not changed.
type syslogChange struct {
	cfg           syslogConfig
	network, addr string
	conn          net.Conn
}

var syslogFormats = []string{"rfc5424", "cef", "json"}

// parseSyslogTarget splits a target into the network and address to
// dial. A bare host:port is UDP, as syslog traditionally is.
func parseSyslogTarget(target string) (network, addr string) {
	if rest, ok := strings.CutPrefix(target, "tcp://"); ok {
		return "tcp", rest
	}
	if rest, ok := strings.CutPrefix(target, "udp://"); ok {
		return "udp", rest
	}
	return "udp", target
}

func dialSyslog(network, addr string) (net.Conn, error) {
	return net.DialTimeout(network, addr, 5*time.Second)
}

func (k *syslogSink) dialer() func(network, addr string) (net.Conn, error) {
	if k.dial != nil {
		return k.dial
	}
	return dialSyslog
}

// settings reports the configuration the sink is running.
func (k *syslogSink) settings() syslogConfig {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return syslogConfig{Enabled: k.enabled, Target: k.target, Format: k.format}
}

// prepare checks cfg and, when it turns forwarding on to a target the
// sink is not already connected to, dials that target. It changes
// nothing: if it fails, the sink carries on exactly as before, so a
// mistyped address cannot stop forwarding that works. The caller holds
// edit from before it reads the settings until it has applied the change.
func (k *syslogSink) prepare(cfg syslogConfig) (syslogChange, error) {
	cfg.Target = strings.TrimSpace(cfg.Target)
	if cfg.Format == "" {
		cfg.Format = "rfc5424"
	}
	if !slices.Contains(syslogFormats, cfg.Format) {
		return syslogChange{}, fmt.Errorf("format must be rfc5424, cef or json")
	}
	ch := syslogChange{cfg: cfg}
	if cfg.Target != "" {
		ch.network, ch.addr = parseSyslogTarget(cfg.Target)
	}
	if !cfg.Enabled {
		return ch, nil
	}
	if cfg.Target == "" {
		return syslogChange{}, fmt.Errorf("forwarding needs a target")
	}

	k.mu.RLock()
	connected := k.conn != nil && k.network == ch.network && k.addr == ch.addr
	k.mu.RUnlock()
	if connected {
		return ch, nil
	}
	// Dial now so a bad address is reported to whoever is saving the
	// setting, rather than failing silently on every event afterwards.
	conn, err := k.dialer()(ch.network, ch.addr)
	if err != nil {
		return syslogChange{}, fmt.Errorf("could not reach %s over %s: %w", ch.addr, ch.network, err)
	}
	ch.conn = conn
	return ch, nil
}

// apply swaps a prepared change in, closing the connection it replaces.
func (k *syslogSink) apply(ch syslogChange) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !ch.cfg.Enabled || ch.conn != nil {
		if k.conn != nil {
			k.conn.Close()
		}
		k.conn = ch.conn
	}
	k.enabled, k.target, k.format = ch.cfg.Enabled, ch.cfg.Target, ch.cfg.Format
	k.network, k.addr = ch.network, ch.addr
	k.retryAt = time.Time{}
	if ch.conn != nil {
		k.watch(ch.conn)
	}
	if !k.enabled {
		k.queue, k.dropped = nil, 0
	}
}

const (
	// syslogRetryEvery spaces the attempts to reach a collector that is down.
	syslogRetryEvery = 30 * time.Second
	// syslogWriteTimeout is how long a collector may leave a line unread.
	syslogWriteTimeout = 10 * time.Second
	// maxSyslogQueue is how many events wait for a collector that is down:
	// several days of an ordinary server's, and a few megabytes.
	maxSyslogQueue = 10_000
)

type queuedEvent struct {
	seq    uint64
	ev     auditEvent
	detail string
}

// watch notices a TCP collector that closes the connection, as one that is
// restarted does. The first write to a closed connection succeeds, so the
// event in it would be lost without an error.
func (k *syslogSink) watch(conn net.Conn) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	go func() {
		_, _ = io.Copy(io.Discard, tcp)
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.conn == conn {
			conn.Close()
			k.conn = nil
		}
	}()
}

// forwardSyslog queues ev for the collector. It never waits for one.
func (s *Server) forwardSyslog(ev auditEvent, detail string) {
	k := s.syslog
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.enabled {
		return
	}
	if ev.at.IsZero() {
		ev.at = time.Now()
	}
	if detail != "" {
		ev.Detail = nil // the caller's map, which may have changed by the time it is sent
	}
	if len(k.queue) >= maxSyslogQueue {
		k.queue = k.queue[1:]
		k.dropped++
	}
	k.lastSeq++
	k.queue = append(k.queue, queuedEvent{k.lastSeq, ev, detail})
	s.startSyslogSender()
}

// startSyslogSender is called with the sink's mu held.
func (s *Server) startSyslogSender() {
	if k := s.syslog; !k.sending && len(k.queue) > 0 {
		k.sending = true
		go s.sendSyslog()
	}
}

// sendSyslog sends the queue, oldest first, and ends when it is empty or the
// collector is down. An event leaves the queue only once it is written.
func (s *Server) sendSyslog() {
	k := s.syslog
	k.mu.Lock()
	defer k.mu.Unlock()
	defer func() { k.sending = false }()
	failures := 0
	for k.enabled && len(k.queue) > 0 {
		if k.conn == nil {
			if wait := time.Until(k.retryAt); wait > 0 {
				if k.retry == nil {
					k.retry = time.AfterFunc(wait, func() {
						k.mu.Lock()
						defer k.mu.Unlock()
						k.retry = nil
						s.startSyslogSender()
					})
				}
				return
			}
			s.redialSyslog()
			continue
		}
		conn, head := k.conn, k.queue[0]
		line := syslogLine(k.format, head.ev, head.detail)
		if k.network == "udp" && len(line) > maxSyslogPacket {
			short := head.ev
			short.Target = safeTruncate(short.Target, 1000)
			line = syslogLine(k.format, short, `{"omitted":"too long for one UDP packet; see the audit log"}`)
		}
		k.mu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(syslogWriteTimeout))
		_, err := conn.Write([]byte(line + "\n"))
		k.mu.Lock()
		if err != nil {
			// Unless a save replaced the connection meanwhile, try another
			// at once: a collector that restarted answers. One that takes
			// connections and fails every write is left alone for a while.
			if k.conn == conn {
				conn.Close()
				k.conn = nil
				if failures++; failures > 1 {
					failures = 0
					k.retryAt = time.Now().Add(syslogRetryEvery)
					s.logger.Warn("syslog forwarding is down", "target", k.target, "waiting", len(k.queue), "error", err)
				}
			}
			continue
		}
		failures = 0
		// The head may be gone: the queue filled up, or was emptied by
		// turning forwarding off, while it was being written.
		if len(k.queue) > 0 && k.queue[0].seq == head.seq {
			k.queue = k.queue[1:]
		}
		if k.dropped > 0 {
			s.logger.Warn("audit events were not forwarded: the syslog collector was away for too long", "events", k.dropped)
			k.dropped = 0
		}
	}
}

// redialSyslog makes one attempt to reach the collector, with mu released
// while it dials.
func (s *Server) redialSyslog() {
	k := s.syslog
	network, addr, dial := k.network, k.addr, k.dialer()
	k.mu.Unlock()
	c, err := dial(network, addr)
	k.mu.Lock()
	if !k.enabled || k.conn != nil || k.network != network || k.addr != addr {
		if c != nil {
			c.Close() // reconfigured meanwhile
		}
		return
	}
	if err != nil {
		k.retryAt = time.Now().Add(syslogRetryEvery)
		s.logger.Warn("syslog forwarding is down", "target", k.target, "waiting", len(k.queue), "error", err)
		return
	}
	k.conn = c
	k.watch(c)
	s.logger.Info("syslog forwarding is connected again", "target", k.target)
}

// syslogLine renders one audit event in a forwarding format.
func syslogLine(format string, ev auditEvent, detail string) string {
	host, _ := os.Hostname()
	at := ev.at
	if at.IsZero() {
		at = time.Now()
	}
	when := at.UTC().Format(time.RFC3339)
	var line string
	switch format {
	case "cef":
		// CEF severity is 0-10; audit events map to a narrow band because
		// they are records of intent, not detections.
		sev := map[string]int{"info": 3, "notice": 5, "warning": 7, "critical": 9}[ev.Severity]
		line = fmt.Sprintf("CEF:0|mustra|mustra|1.0|%s|%s|%d|suser=%s target=%s outcome=%s",
			cefEscape(ev.Action), cefEscape(ev.Action), sev,
			cefValue(ev.Actor), cefValue(ev.Target), cefValue(ev.Outcome))
		if detail != "" {
			// Under a key of its own: text without one belongs to the value
			// before it.
			line += " msg=" + cefValue(detail)
		}
		line += fmt.Sprintf(" rt=%d", at.UnixMilli()) // CEF has no time in its header
	case "json":
		b, _ := json.Marshal(map[string]any{
			"ts": when, "host": host,
			"action": ev.Action, "actor": ev.Actor, "target": ev.Target,
			"agent_id": ev.AgentID, "outcome": ev.Outcome, "severity": ev.Severity,
			"detail": detail,
		})
		line = string(b)
	default: // rfc5424
		pri := 13 // user.notice
		if ev.Severity == "warning" {
			pri = 12
		} else if ev.Severity == "critical" {
			pri = 10 // user.crit: identity and permission changes
		}
		// The message body is a JSON object rather than key=value text.
		// A syslog collector still frames and routes it by the header,
		// while anything downstream — Loki's `| json`, Splunk, Elastic —
		// gets real fields instead of a string to regex apart. Structured
		// framing on the outside, structured content on the inside.
		var fields any = ev.Detail
		if detail != "" {
			fields = json.RawMessage(detail)
		}
		body, err := json.Marshal(map[string]any{
			"action": ev.Action, "actor": ev.Actor, "target": ev.Target,
			"agent_id": ev.AgentID, "outcome": ev.Outcome,
			"severity": ev.Severity, "detail": fields,
		})
		if err != nil {
			// Detail couldn't be encoded. The action still has to be valid JSON.
			body, _ = json.Marshal(map[string]string{"action": ev.Action})
		}
		line = fmt.Sprintf("<%d>1 %s %s mustra - %s - %s",
			pri, when, host, ev.Action, body)
	}
	return line
}

// cefValue escapes a value of the extension, where an equals sign would start
// another field and a pipe is plain text.
func cefValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, "=", `\=`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`).Replace(s)
}

func cefEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.ReplaceAll(s, "\n", " ")
}

// recordAudit writes an audit row, trying again on a fresh connection when
// the first attempt fails. A restore terminates every database connection,
// including the pooled ones, and the restore's own audit row used to go to a
// dead connection and be lost (#41): the pool replaces a broken connection
// on the next attempt, so a short retry is all it takes.
func (s *Server) recordAudit(ctx context.Context, e store.AuditEvent) error {
	var err error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return err
			case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
			}
		}
		if err = s.store.RecordAuditEvent(ctx, e); err == nil {
			return nil
		}
	}
	return err
}
