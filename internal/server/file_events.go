package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Real-time file events, server half.
//
// This is the one place mustra learns something the moment it happens
// rather than at the next collection, and the difference is worth being
// precise about. A hunt matches indicators against cached sensor data on a
// fifteen-minute timer, so a file that lands and is deleted between two
// sweeps is invisible to it. An event arrives seconds after the write, and
// is matched against the same indicators here — so a known-bad filename
// dropped into /etc/cron.d raises its finding while it is still there.
//
// What this deliberately does not claim is attribution. The event says a
// path changed and when; it does not say which process did it. That needs
// kernel plumbing mustra does not have (ETW, eBPF, EndpointSecurity), and
// a plausible guess would be worse than the honest gap.

func (s *Server) consumeFileEvents(ctx context.Context) (jetstream.ConsumeContext, error) {
	cons, err := s.js.CreateOrUpdateConsumer(ctx, bnats.AgentStreamName, jetstream.ConsumerConfig{
		Durable:       "server-file-events",
		FilterSubject: bnats.AgentFileEventsWildcard(),
		AckPolicy:     jetstream.AckExplicitPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("create file event consumer: %w", err)
	}
	return cons.Consume(func(msg jetstream.Msg) {
		var batch proto.FileEventBatch
		if err := json.Unmarshal(msg.Data(), &batch); err != nil {
			s.logger.Warn("discarding malformed file event batch", "error", err)
			msg.Term()
			return
		}
		// Attributed from the subject; see natsauth_ingest.go.
		id, err := attributeFromSubject(msg.Subject(), batch.AgentID)
		if err != nil {
			s.logger.Warn("discarding misattributed file event batch", "error", err)
			msg.Term()
			return
		}
		batch.AgentID = id
		if err := s.handleFileEvents(ctx, messageID(msg), batch); err != nil {
			s.retryOrTerm(msg, "file events", err)
			return
		}
		msg.Ack()
	})
}

// fileOpText says what happened to a file in a finding's words.
func fileOpText(op string) string {
	switch op {
	case "create":
		return "was created"
	case "write":
		return "was written to"
	case "remove":
		return "was deleted"
	case "rename":
		return "was renamed or moved away"
	case "chmod":
		return "had its permissions or attributes changed"
	}
	return "was changed"
}

func (s *Server) handleFileEvents(ctx context.Context, message string, batch proto.FileEventBatch) error {
	// Indicators are read once per batch rather than once per event: a
	// package install can produce two hundred paths, and two hundred
	// round-trips to answer the same question is how a security feature
	// becomes the reason the database is busy.
	iocs, err := s.store.ListIOCs(ctx)
	if err != nil {
		return err
	}
	var pathIOCs []store.IOC
	for _, i := range iocs {
		if i.Enabled && i.Kind == store.IOCFilePath && strings.TrimSpace(i.Value) != "" {
			pathIOCs = append(pathIOCs, i)
		}
	}

	rows := make([]store.FileEvent, 0, len(batch.Events)+1)
	var found eventHits
	hits := map[string]int{} // ioc id -> paths it matched here
	hitAt := map[string]time.Time{}
	byID := map[string]store.IOC{}
	for _, i := range iocs {
		byID[i.ID] = i
	}

	for _, ev := range batch.Events {
		row := store.FileEvent{
			AgentID: batch.AgentID, Path: ev.Path, Op: ev.Op, At: ev.At, Count: 1,
		}
		lower := strings.ToLower(ev.Path)
		for _, ioc := range pathIOCs {
			if strings.Contains(lower, strings.ToLower(ioc.Value)) {
				// The row has room for one; every one has its finding.
				if row.MatchedIOC == "" {
					row.MatchedIOC = ioc.ID
				}
				hits[ioc.ID]++
				found.iocs = append(found.iocs, store.IOCFinding{
					ID: idgen.New("ioc-f-"), IOCID: ioc.ID, AgentID: batch.AgentID, MatchedValue: ev.Path,
					Context: fmt.Sprintf("seen in real time: %s %s (matches %s)", ev.Path, fileOpText(ev.Op), ioc.Value),
					// Not its removal: that is often the answer to the finding.
					Happened: ev.Op == "create" || ev.Op == "write",
				})
				hitAt[ioc.ID] = ev.At
			}
		}
		if sig := s.matchSignals(ctx, &found, batch.AgentID, "file", fileFields(ev), ev.Op+" "+ev.Path, 1, ev.At); sig != "" && row.MatchedIOC == "" {
			row.MatchedIOC = sig
		}
		if rule := s.matchSigmaRules(ctx, &found, batch.AgentID, fileSigmaEvent(ev), ev.Op+" "+ev.Path, 1, ev.At); rule != "" && row.MatchedIOC == "" {
			row.MatchedIOC = rule
		}
		row.Labels, _, _ = s.labelChange(ctx, batch.AgentID, ev.Path, ev.Op, ev.At)
		rows = append(rows, row)
	}
	if batch.Suppressed > 0 {
		// Recorded as a row of its own so a quiet-looking window is never a
		// lie. The events themselves are gone; the fact that there were
		// many is not.
		rows = append(rows, store.FileEvent{
			AgentID: batch.AgentID, Op: "suppressed", At: batch.Until,
			Count: batch.Suppressed,
		})
	}
	recorded, err := s.recordEvents(ctx, store.EventBatch{AgentID: batch.AgentID, MessageID: message, Files: rows}, found)
	if err != nil || recorded.Duplicate {
		return err
	}
	// YARA rules that scan on change see these files at the next flush.
	s.queueYaraOnChange(ctx, batch.AgentID, batch.Events)
	if len(batch.Events) > 0 || batch.Suppressed > 0 {
		s.logger.Debug("file events recorded", "agent_id", batch.AgentID,
			"events", len(batch.Events), "suppressed", batch.Suppressed,
			"watching", batch.Watching)
	}

	if len(recorded.NewIOCs) == 0 {
		return nil
	}
	// Resolved only once there is something to announce: this is a full
	// agents scan, and doing it per batch per endpoint every five seconds
	// in steady state is a lot of database for nothing.
	hostname := s.hostnameFor(ctx, batch.AgentID)
	for iocID, paths := range recorded.NewIOCs {
		ioc := byID[iocID]
		severity := ioc.Severity
		if severity != "critical" && severity != "info" {
			severity = "warning"
		}
		s.logger.Warn("indicator matched in real time", "ioc", ioc.Name,
			"host", hostname, "paths", hits[iocID])
		s.notify(ctx, severity, "Threat Response",
			"Indicator seen as it happened: "+ioc.Name,
			fmt.Sprintf("%s on %s, within seconds.",
				summariseCount(paths, "paths"), hostname), "/hunt#findings")
		s.findingRaised(ctx, detectionFinding{Kind: "indicator", RuleID: ioc.ID, Name: ioc.Name, Severity: ioc.Severity,
			AgentID: batch.AgentID, Value: paths[0], At: hitAt[iocID]})
	}

	return nil
}

// hostnameFor resolves a hostname for a message, falling back to the agent
// ID. A notification naming an opaque identifier is one somebody has to go
// and look up before they can act on it.
//
// One row: this runs for every file and process event batch, on their
// consumers, where a whole-table read per batch grows with the fleet.
func (s *Server) hostnameFor(ctx context.Context, agentID string) string {
	h, err := s.store.GetAgentHostname(ctx, agentID)
	if err != nil || h == "" {
		return agentID
	}
	return h
}

// fileEventPruneLoop keeps the table a fortnight deep. Hourly rather than
// on every insert: the work is a range delete on an indexed column, and
// doing it in the hot path of a burst is the wrong time to do it.
func (s *Server) fileEventPruneLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.store.PruneEventMessages(ctx, store.EventMessageRetention); err != nil {
				s.logger.Warn("prune event messages failed", "error", err)
			}
			n, err := s.store.PruneFileEvents(ctx, store.FileEventRetention)
			if err != nil {
				s.logger.Warn("prune file events failed", "error", err)
				continue
			}
			if n > 0 {
				s.logger.Info("pruned old file events", "rows", n)
			}
		}
	}
}

// --- HTTP ---

// listFileEventsResponse is what GET /api/file-events answers.
type listFileEventsResponse struct {
	Events        []store.FileEvent      `json:"events"`
	RetentionDays int                    `json:"retention_days"`
	Summary       store.FileEventSummary `json:"summary"`
}

func (s *Server) handleListFileEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.store.ListFileEvents(r.Context(),
		r.URL.Query().Get("agent"), matchedOnly(r), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	summary, err := s.store.FileEventSummary(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listFileEventsResponse{
		Events: events, Summary: summary,
		RetentionDays: int(store.FileEventRetention.Hours() / 24),
	})
}

// matchedOnly reads ?matched=. Any value used to switch it on, so callers may
// send any; the ones that plainly say no are taken at their word.
func matchedOnly(r *http.Request) bool {
	v := r.URL.Query().Get("matched")
	on, err := strconv.ParseBool(v)
	return v != "" && (err != nil || on)
}
