package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
	"github.com/mustra-dev/mustra/internal/store"
)

// eventHits is what the events of one message matched. It is recorded with
// the events, in one transaction, so that a message the broker delivers
// again raises no count a second time.
type eventHits struct {
	signals []signalHit
	rules   []ruleHit
	iocs    []store.IOCFinding
}

type signalHit struct {
	signal  store.Signal
	at      time.Time
	finding store.SignalFinding
}

type ruleHit struct {
	rule    store.DetectionRule
	event   string // the kind
	summary string
	at      time.Time
	finding store.RuleFinding
	counted *sigma.Hit // for a rule that counts events
	counter *sigma.Counter
}

// messageID names a message the same way each time it is delivered. An agent
// that sends one again, because the answer to the first time never came,
// gives it the same ID; otherwise its place in the stream names it.
func messageID(msg jetstream.Msg) string {
	if id := msg.Headers().Get(jetstream.MsgIDHeader); strings.HasPrefix(id, proto.MessageIDPrefix) && len(id) <= 64 {
		return id
	}
	meta, err := msg.Metadata()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d@%d", meta.Sequence.Stream, meta.Timestamp.UnixNano())
}

// recordEvents saves a message's events with what they matched, then tells
// about the findings that are new.
func (s *Server) recordEvents(ctx context.Context, b store.EventBatch, hits eventHits) (store.EventBatchResult, error) {
	for _, h := range hits.signals {
		b.Signals = append(b.Signals, h.finding)
	}
	for _, h := range hits.rules {
		b.Rules = append(b.Rules, h.finding)
	}
	b.IOCs = hits.iocs
	res, err := s.store.RecordEventBatch(ctx, b)
	if err != nil {
		for _, h := range hits.rules {
			if h.counted != nil {
				h.counter.Undo(h.counted)
			}
		}
		return res, err
	}
	for _, h := range hits.signals {
		if !res.NewSignals[h.signal.ID] {
			continue
		}
		delete(res.NewSignals, h.signal.ID) // told once, about the first event
		host, summary := s.hostnameFor(ctx, b.AgentID), h.finding.Summary
		severity := h.signal.Severity
		if severity != "critical" && severity != "info" {
			severity = "warning"
		}
		s.logger.Warn("signal fired", "signal", h.signal.Name, "host", host, "kind", h.finding.Kind, "event", summary)
		s.notify(ctx, severity, "Threat Response", "Signal fired: "+h.signal.Name,
			fmt.Sprintf("%s on %s: %s", h.finding.Kind, host, safeTruncate(summary, 200)), "/hunt#signals")
		s.findingRaised(ctx, detectionFinding{Kind: "signal", RuleID: h.signal.ID, Name: h.signal.Name, Severity: h.signal.Severity, AgentID: b.AgentID, At: h.at})
	}
	for _, h := range hits.rules {
		if !res.NewRules[h.rule.ID] {
			continue
		}
		delete(res.NewRules, h.rule.ID)
		host := s.hostnameFor(ctx, b.AgentID)
		s.logger.Warn("sigma rule matched", "rule", h.rule.Name, "host", host, "kind", h.event, "event", h.summary)
		s.notifyDetection(ctx, h.rule, b.AgentID, host,
			fmt.Sprintf("%s on %s: %s", h.rule.Logsource, host, safeTruncate(h.summary, 200)),
			map[string]any{"category": h.rule.Logsource})
		s.findingRaised(ctx, detectionFinding{Kind: "sigma", RuleID: h.rule.ID, Name: h.rule.Name, Severity: h.rule.Severity, AgentID: b.AgentID, At: h.at})
	}
	return res, nil
}
