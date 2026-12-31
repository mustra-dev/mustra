package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

// The recorder: registry, network, DNS and logon events, endpoint half.
//
// The third real-time feed beside file and process events, and the one
// that turns "what ran" into "what it did": a process that connected out
// to port 4444, resolved a twenty-character hostname, wrote a Run key, or
// followed forty failed logons from one address. Each kind has its own
// producer per platform (recorder_*.go); this file is the shared loop —
// collapse identical events inside a flush, cap the batch, count what was
// dropped, and publish — which is the same discipline the other two feeds
// keep, for the same reason: an unbounded feed is worse than none.
//
// What each platform can see, honestly:
//
//	network   every platform — a diff of the connection table every few
//	          seconds. A connection shorter than the interval is missed.
//	logon     Linux from the journal (sshd, sudo, login); Windows from the
//	          Security log (4624/4625/4648); macOS from `last`.
//	registry  Windows only: a diff of the persistence keys every few
//	          seconds (Run, RunOnce, Winlogon, IFEO, services, tasks, LSA
//	          packages, Defender exclusions), plus Sysmon 12/13/14 when
//	          Sysmon is installed. Linux and macOS have no registry.
//	dns       Windows only: new entries in the DNS client cache, plus Sysmon
//	          22 when present. Linux and macOS report none — seeing queries
//	          there needs eBPF or a packet tap the agent does not carry.
//	log       events of Windows event logs and of auditd and the system
//	          log on Linux, but only those that a detection rule the server
//	          sent matches; without such rules no log is opened
//	          (logfollow.go).
//
// The batch carries which mechanism produced each kind, so an empty feed
// is read correctly.
const (
	recorderFlushInterval = 5 * time.Second
	recorderPollInterval  = 5 * time.Second
	maxRecorderPerBatch   = 200

	// Log events carry whole script blocks, so they have limits of their own,
	// per flush interval, and leave early when a message gets large.
	maxLogEvents   = 200
	maxLogBytes    = 2 << 20
	logMessageSize = 400 << 10
)

type recorder struct {
	agent   *Agent
	events  chan proto.RecorderEvent
	pending map[string]*proto.RecorderEvent
	order   []string
	// others is how many of pending are not log events. logEvents and logBytes
	// count those since the last tick, logPending the bytes not yet sent.
	others, logEvents, logBytes, logPending int

	suppressed int
	// suppressedByKind splits suppressed by event kind, so the server can
	// book a DNS or registry storm under its own kind (#123).
	suppressedByKind map[string]int
	since            time.Time
	sourcesMu        sync.Mutex
	sources          map[string]string
}

func (a *Agent) runRecorder(ctx context.Context) {
	r := &recorder{
		agent:   a,
		events:  make(chan proto.RecorderEvent, 4096),
		pending: map[string]*proto.RecorderEvent{},
		since:   time.Now().UTC(),
		sources: map[string]string{"network": "netpoll", "logon": "none", "registry": "none", "dns": "none"},
	}
	go r.networkLoop(ctx)
	startRecorderPlatform(ctx, r)
	go r.followLogs(ctx)
	a.logger.Info("recorder started", "sources", r.sourceSnapshot())
	flush := time.NewTicker(recorderFlushInterval)
	defer flush.Stop()
	for {
		select {
		case <-ctx.Done():
			r.stop(ctx)
			return
		case ev := <-r.events:
			r.record(ev)
			if r.logPending >= logMessageSize {
				r.flush(ctx)
			}
		case <-flush.C:
			r.flush(ctx)
			r.logEvents, r.logBytes = 0, 0
		}
	}
}

// stop sends what was gathered since the last flush, as procWatcher.stop.
func (r *recorder) stop(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	for {
		select {
		case ev := <-r.events:
			r.record(ev)
			if r.logPending >= logMessageSize {
				r.flush(ctx)
			}
		default:
			r.flush(ctx)
			return
		}
	}
}

func (r *recorder) setSource(kind, source string) {
	r.sourcesMu.Lock()
	r.sources[kind] = source
	r.sourcesMu.Unlock()
}

func (r *recorder) sourceSnapshot() map[string]string {
	r.sourcesMu.Lock()
	defer r.sourcesMu.Unlock()
	out := map[string]string{}
	for k, v := range r.sources {
		out[k] = v
	}
	return out
}

// emit hands an event to the loop without ever blocking a producer: a
// storm is counted as suppressed rather than stalling the poller that
// would otherwise see the next one.
func (r *recorder) emit(ev proto.RecorderEvent) {
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	select {
	case r.events <- ev:
	default:
		r.countSuppressed(ev.Kind)
	}
}

// countSuppressed counts one event dropped, under the lock emit's
// producers share with flush.
func (r *recorder) countSuppressed(kind string) { r.countSuppressedN(kind, 1) }

func (r *recorder) countSuppressedN(kind string, n int) {
	r.sourcesMu.Lock()
	defer r.sourcesMu.Unlock()
	r.suppressed += n
	if r.suppressedByKind == nil {
		r.suppressedByKind = map[string]int{}
	}
	r.suppressedByKind[kind] += n
}

func (r *recorder) record(ev proto.RecorderEvent) {
	key := ev.Kind + "\x00" + ev.Summary + "\x00" + ev.Process + "\x00" + ev.User
	size := 0
	if ev.Kind == sigma.KindLog {
		// Sizes are of the JSON, which is up to six times the text.
		fields, _ := json.Marshal(ev.Fields)
		size = len(fields)
		sum := sha256.Sum256(fields)
		key += "\x00" + string(sum[:])
	}
	if existing, ok := r.pending[key]; ok {
		existing.Count++
		existing.At = ev.At
		return
	}
	if ev.Kind == sigma.KindLog {
		if r.logEvents >= maxLogEvents || r.logBytes+size > maxLogBytes {
			r.countSuppressed(ev.Kind)
			return
		}
		r.logEvents++
		r.logBytes += size
		r.logPending += size
	} else {
		if r.others >= maxRecorderPerBatch {
			r.countSuppressed(ev.Kind)
			return
		}
		r.others++
	}
	ev.Count = 1
	r.pending[key] = &ev
	r.order = append(r.order, key)
}

func (r *recorder) flush(ctx context.Context) {
	r.sourcesMu.Lock()
	suppressed, byKind := r.suppressed, r.suppressedByKind
	r.suppressed, r.suppressedByKind = 0, nil
	r.sourcesMu.Unlock()
	if len(r.pending) == 0 && suppressed == 0 {
		r.since = time.Now().UTC()
		return
	}
	events := make([]proto.RecorderEvent, 0, len(r.pending))
	for _, key := range r.order {
		if ev := r.pending[key]; ev != nil {
			events = append(events, *ev)
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].At.Before(events[j].At) })
	batch := proto.RecorderBatch{AgentID: r.agent.agentID, Events: events, Suppressed: suppressed, SuppressedByKind: byKind, Sources: r.sourceSnapshot(), Since: r.since, Until: time.Now().UTC()}
	r.pending = map[string]*proto.RecorderEvent{}
	r.order = nil
	r.others, r.logPending = 0, 0
	r.since = batch.Until
	payload, err := json.Marshal(batch)
	if err != nil {
		r.agent.logger.Error("marshal recorder batch failed", "error", err)
		return
	}
	if err := r.agent.pub.Publish(ctx, bnats.AgentRecorderEvents(r.agent.agentID), payload); err != nil {
		r.agent.logger.Error("publish recorder events failed", "error", err)
	}
}

// processNames looks up the names of the processes behind one poll's new
// sockets, each once. They are not kept for the next poll: the ID may belong
// to another process by then.
func (r *recorder) processNames(pids []int32) map[int32]string {
	names := map[int32]string{}
	for _, pid := range pids {
		if _, ok := names[pid]; ok || pid <= 0 {
			continue
		}
		names[pid] = ""
		if p, err := process.NewProcess(pid); err == nil {
			names[pid], _ = p.Name()
		}
	}
	return names
}

// networkLoop diffs the connection table. New established or connecting
// outbound flows become "connect"; new listeners become "listen".
// Loopback and link-local peers are skipped: a box talking to itself is
// not a signal, and reporting it would bury the ones that are.
func (r *recorder) networkLoop(ctx context.Context) {
	self := int32(os.Getpid())
	known := map[string]bool{}
	first := true
	tick := time.NewTicker(recorderPollInterval)
	defer tick.Stop()
	for {
		table, err := listConnections(ctx)
		if err != nil {
			r.setSource("network", "none")
		} else {
			seen := map[string]bool{}
			var fresh []connRow
			for _, c := range table.rows() {
				op := ""
				switch {
				case c.Status == "LISTEN":
					op = "listen"
				case c.Status == "ESTABLISHED" || c.Status == "SYN_SENT" || (c.Proto == "udp" && c.RemotePort != 0):
					op = "connect"
				default:
					continue
				}
				if op == "connect" && (c.RemoteIP == "" || isLocalPeer(c.RemoteIP)) {
					continue
				}
				// A socket is the same one from poll to poll by its ID, so a
				// flow is reported once however long it lasts.
				key := op + "|" + c.ID
				seen[key] = true
				if first || known[key] {
					continue
				}
				c.Status = op
				fresh = append(fresh, c)
			}
			// Only new sockets need a process, which is the expensive part.
			if len(fresh) > 0 {
				ids := map[string]bool{}
				for _, c := range fresh {
					ids[c.ID] = true
				}
				pids := table.pidOf(ids)
				names := r.processNames(slices.Collect(maps.Values(pids)))
				for _, c := range fresh {
					pid := pids[c.ID]
					if pid == self {
						continue
					}
					op := c.Status
					name := names[pid]
					ev := proto.RecorderEvent{Kind: "network", Op: op, PID: pid, Process: name, Protocol: c.Proto,
						LocalIP: c.LocalIP, LocalPort: int(c.LocalPort), RemoteIP: c.RemoteIP, RemotePort: int(c.RemotePort)}
					if op == "listen" {
						ev.Summary = fmt.Sprintf("%s listening on %s:%d (%s)", orUnknown(name), c.LocalIP, c.LocalPort, c.Proto)
					} else {
						ev.Summary = fmt.Sprintf("%s -> %s:%d (%s)", orUnknown(name), c.RemoteIP, c.RemotePort, c.Proto)
					}
					r.emit(ev)
				}
			}
			known = seen
			first = false
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func isLocalPeer(ip string) bool {
	return ip == "127.0.0.1" || ip == "::1" || strings.HasPrefix(ip, "127.") || strings.HasPrefix(ip, "fe80:") || ip == "0.0.0.0" || ip == "::"
}

func orUnknown(name string) string {
	if strings.TrimSpace(name) == "" {
		return "(unknown process)"
	}
	return name
}
