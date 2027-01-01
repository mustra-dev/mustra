package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go/jetstream"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// maxRedeliveries bounds how many times a message the server could not
// process is tried again before it is dropped.
//
// A plain Nak is redelivered immediately, so a message that can *never*
// succeed — one that violates a database constraint, say — becomes a hot
// loop: it is retried as fast as the server can fail it, burning CPU,
// flooding the log, and starving every other consumer sharing the
// connection. That is not hypothetical; one agent publishing facts with no
// IP addresses produced 178,000 log lines in ninety seconds. Dropping the
// message loses one update; leaving it spinning loses the whole pipeline.
//
// It counts only failures that can be the message's own: see databaseAway.
const maxRedeliveries = 5

// redeliverAfter is the pause before a failed message is delivered again, and
// redeliverAwayAfter the one once the database has been away for some tries.
const (
	redeliverAfter     = 2 * time.Second
	redeliverAwayAfter = 10 * time.Second
)

// databaseAway reports whether err says that Postgres could not be asked,
// rather than what it thinks of the message: it is restarting, out of
// connections or disk, or the connection broke. Five tries are over in ten
// seconds, less than a restart can take, and a result dropped then is never
// sent again. The stream's own retention bounds how long a message waits.
func databaseAway(err error) bool {
	if errors.Is(err, context.Canceled) {
		return true // the server is stopping; the next one records it
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false // stuck on a statement, which may be this message's doing
	}
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) {
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case strings.HasPrefix(pgErr.Code, "08"), // connection exception
			strings.HasPrefix(pgErr.Code, "53"),  // insufficient resources
			strings.HasPrefix(pgErr.Code, "57P"), // shutting down, starting up
			strings.HasPrefix(pgErr.Code, "58"),  // system error
			pgErr.Code == "25006":                // read-only, as a standby is
			return true
		}
		return false
	}
	// Not net.Error: a bare errno, as of a file that cannot be written, is one.
	var netErr *net.OpError
	return errors.As(err, &netErr) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || pgconn.SafeToRetry(err)
}

// retryOrTerm redelivers a failed message with backoff, and gives up on it
// once it is clear the failure is permanent rather than transient.
func (s *Server) retryOrTerm(msg jetstream.Msg, kind string, cause error) {
	meta, err := msg.Metadata()
	spent := err == nil && meta.NumDelivered >= maxRedeliveries
	if spent && databaseAway(cause) {
		msg.NakWithDelay(redeliverAwayAfter)
		return
	}
	if spent {
		s.logger.Error("dropping message after repeated failures",
			"kind", kind, "deliveries", meta.NumDelivered, "error", cause)
		msg.Term()
		return
	}
	msg.NakWithDelay(redeliverAfter)
}

// consumeFacts records each agent's self-description. Durable for the same
// reason consumeHeartbeats is.
func (s *Server) consumeFacts(ctx context.Context) (jetstream.ConsumeContext, error) {
	cons, err := s.js.CreateOrUpdateConsumer(ctx, bnats.AgentStreamName, jetstream.ConsumerConfig{
		Durable:       "server-facts",
		FilterSubject: bnats.AgentFactsWildcard(),
		AckPolicy:     jetstream.AckExplicitPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("create facts consumer: %w", err)
	}
	return cons.Consume(func(msg jetstream.Msg) {
		var facts proto.Facts
		if err := json.Unmarshal(msg.Data(), &facts); err != nil {
			s.logger.Warn("discarding malformed facts", "error", err)
			msg.Term()
			return
		}
		id, err := attributeFromSubject(msg.Subject(), facts.AgentID)
		if err != nil {
			s.logger.Warn("discarding misattributed facts", "error", err)
			msg.Term()
			return
		}
		facts.AgentID = id
		normalizeFacts(&facts)
		if err := s.store.RecordFacts(ctx, facts); err != nil {
			s.logger.Warn("record facts failed", "error", err, "agent_id", facts.AgentID)
			s.retryOrTerm(msg, "facts", err)
			return
		}
		msg.Ack()
		if meta, err := msg.Metadata(); err == nil {
			s.noteSharedIdentity(ctx, facts, meta.Timestamp)
		}
		s.refreshAgentHub(ctx)
	})
}

// ingestSensorMessage records one message of the sensor consumer. A nil
// return means it is stored (or superseded) and can be acknowledged,
// errDiscard that it never can be; any other error is retried.
//
// Several run at once, for different agents (sensor_ingest.go).
func (s *Server) ingestSensorMessage(ctx context.Context, it *ingestItem) error {
	var snap proto.SensorSnapshot
	if err := json.Unmarshal(it.data, &snap); err != nil {
		s.logger.Warn("discarding malformed sensor snapshot", "error", err)
		return errDiscard
	}
	id, err := attributeFromSubject(it.subject, snap.AgentID)
	if err != nil {
		s.logger.Warn("discarding misattributed sensor snapshot", "error", err)
		return errDiscard
	}
	snap.AgentID = id
	// The subject's last token is the kind the broker routed; the body
	// must agree, or a snapshot could be filed under a kind its
	// publisher was not reporting on that subject.
	if subjectKind := it.subject[strings.LastIndex(it.subject, ".")+1:]; string(snap.Sensor) != subjectKind {
		s.logger.Warn("discarding sensor snapshot whose kind disagrees with its subject", "agent_id", id,
			"sensor", snap.Sensor, "subject", it.subject)
		return errDiscard
	}
	normalized, err := normalizeSnapshotData(snap.Sensor, snap.Data)
	if err != nil {
		s.logger.Warn("discarding sensor snapshot that does not match its type", "agent_id", id,
			"sensor", snap.Sensor, "error", err)
		return errDiscard
	}
	if snap.Sensor == proto.SensorContainers {
		normalized = s.concludeContainers(normalized)
	}
	snap.Data = normalized
	collected := madeAt(snap.Timestamp, it.sentAt, it.at)
	if snap.Sensor == proto.SensorPatchStatus {
		// Compared with the time of the list it describes, so by the same clock.
		snap.Data = shiftPatchCheck(snap.Data, collected.Sub(snap.Timestamp))
	}
	snap.Timestamp = collected
	if err := s.recordSnapshot(ctx, snap, it.at); err != nil {
		if !errors.Is(err, errDiscard) {
			s.logger.Warn("record sensor data failed", "error", err, "agent_id", snap.AgentID, "sensor", snap.Sensor)
		}
		return err
	}
	return nil
}

// recordSnapshot stores one validated snapshot and does what follows from
// it. streamAt is when the message entered the stream. It decides which of
// two snapshots is newer: messages this server never answered come back
// after ones it has stored since, and the endpoint's own clock may jump.
func (s *Server) recordSnapshot(ctx context.Context, snap proto.SensorSnapshot, streamAt time.Time) error {
	switch snap.Sensor {
	case proto.SensorSaaS:
		// Measurements, not a snapshot: added into SaaS monitoring's own
		// tables, once per batch (saas_api.go).
		return s.recordSaaSReport(ctx, snap, streamAt)
	case proto.SensorReveal:
		// A scan report, not a periodic snapshot: it lands in Reveal's
		// own tables rather than the per-sensor cache.
		return s.recordRevealReport(ctx, snap, streamAt)
	case proto.SensorYara:
		// A YARA scan's report: findings, not a snapshot (detect_rules.go).
		return s.recordYaraReport(ctx, snap)
	case proto.SensorNetSurvey:
		// Likewise a network survey's report (netsurvey_api.go).
		return s.recordNetSurveyReport(ctx, snap)
	case proto.SensorSBOM:
		// And an SBOM scan's, filed against shared component
		// identities (sbom_api.go).
		return s.recordSBOMReport(ctx, snap, streamAt)
	case proto.SensorIntegrity:
		// Integrity is diffed against the stored snapshot *before* it is
		// overwritten — once the new state is saved the previous one is
		// gone, and with it any way to see what changed. A superseded
		// snapshot must not be diffed at all: against the newer one it
		// would report every change since, backwards.
		superseded, err := s.store.SensorSuperseded(ctx, snap.AgentID, string(snap.Sensor), streamAt)
		if err != nil {
			return err
		}
		if superseded {
			s.logSuperseded(snap)
			return nil
		}
		up, err := s.diffIntegritySnapshot(ctx, snap.AgentID, snap.Data, storableCut(snap.IntegrityCut), snap.WatchRevision)
		if err != nil {
			return err
		}
		stored, err := s.store.RecordIntegritySnapshot(ctx, snap.AgentID, snap.Timestamp, streamAt, snap.Data, up)
		if err != nil {
			return err
		}
		if !stored {
			s.logSuperseded(snap)
		} else if len(up.Changes) > 0 {
			s.logger.Info("file integrity changes detected", "agent_id", snap.AgentID,
				"changes", len(up.Changes), "expected", up.Changes[0].Expected)
		}
		return nil
	case proto.SensorPatchStatus:
		snap.Data = s.carryPatchFailingSince(ctx, snap.AgentID, snap.Data)
	case proto.SensorSecurityPosture:
		// Recovery passwords go to the encrypted escrow table and
		// never into the sensor cache.
		snap.Data = s.escrowRecoveryKeys(ctx, snap)
	}
	if strings.HasPrefix(string(snap.Sensor), "custom_") {
		return s.store.RecordCustomSensor(ctx, snap, streamAt)
	}
	stored, err := s.store.RecordSensorSnapshot(ctx, snap.AgentID, string(snap.Sensor), snap.Timestamp, streamAt, snap.Data)
	if err != nil {
		return err
	}
	if !stored {
		s.logSuperseded(snap)
		return nil
	}
	if snap.Sensor == proto.SensorPatches {
		s.recordPatchObservations(ctx, snap)
	}
	// The software list a remediation's endpoint sends once the
	// direct refresh failed (vulnscan_after.go).
	if snap.Sensor == proto.SensorInstalledApps && s.remediatedRecently(snap.AgentID) {
		s.requestVulnScan()
	}
	return nil
}

func (s *Server) logSuperseded(snap proto.SensorSnapshot) {
	s.logger.Debug("ignoring a late sensor snapshot; a newer one is stored", "agent_id", snap.AgentID, "sensor", snap.Sensor)
}

// consumeActionResults records the real outcome of a command that outlived
// its request/reply — today that means apply_patches, which acknowledges in
// milliseconds and finishes minutes or hours later.
//
// Durable, like the other consumers, and for a sharper reason here: a patch
// run routinely outlasts a server deploy. If this were ephemeral, restarting
// the server mid-run would drop the result and leave the deployment open
// forever with no way to learn how it ended.
func (s *Server) consumeActionResults(ctx context.Context) (jetstream.ConsumeContext, error) {
	cons, err := s.js.CreateOrUpdateConsumer(ctx, bnats.AgentStreamName, jetstream.ConsumerConfig{
		Durable:       "server-action-results",
		FilterSubject: bnats.AgentActionResultWildcard(),
		AckPolicy:     jetstream.AckExplicitPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("create action result consumer: %w", err)
	}
	return cons.Consume(func(msg jetstream.Msg) {
		var res proto.AgentActionResult
		if err := json.Unmarshal(msg.Data(), &res); err != nil {
			s.logger.Warn("discarding malformed action result", "error", err)
			msg.Term()
			return
		}
		id, err := attributeFromSubject(msg.Subject(), res.AgentID)
		if err != nil {
			s.logger.Warn("discarding misattributed action result", "error", err)
			msg.Term()
			return
		}
		res.AgentID = id
		if meta, err := msg.Metadata(); err == nil {
			res.Timestamp = madeAt(res.Timestamp, sentAt(msg), meta.Timestamp)
		}
		if res.DeployEvent != nil {
			ev := *res.DeployEvent
			if msg.Subject() != bnats.AgentActionResult(ev.AgentID) {
				msg.Term()
				return
			}
			if err := s.consumeDeployEvent(ctx, ev); err != nil {
				s.retryOrTerm(msg, "deploy event", err)
				return
			}
			msg.Ack()
			return
		}
		if res.ActionID == "" {
			s.logger.Warn("discarding action result with no action id", "agent_id", res.AgentID)
			msg.Term()
			return
		}
		// Network quarantine has its own state to move and its own
		// notifications; none of the patch handling below applies.
		if res.Kind == proto.KindQuarantine {
			if err := s.consumeQuarantineResult(ctx, res); err != nil {
				s.retryOrTerm(msg, "quarantine result", err)
				return
			}
			msg.Ack()
			return
		}
		if res.Kind == proto.KindRevealFile {
			if err := s.consumeRevealFileResult(ctx, res); err != nil {
				s.retryOrTerm(msg, "reveal file result", err)
				return
			}
			msg.Ack()
			return
		}
		// A help request names no action of ours: it files a triage item.
		if res.Kind == proto.KindHelpRequest {
			if err := s.consumeHelpRequest(ctx, res); err != nil {
				s.retryOrTerm(msg, "help request", err)
				return
			}
			msg.Ack()
			return
		}
		// A timeout is reported as its own status rather than folded into
		// "failed": the update may well still be installing on the device,
		// so "we stopped watching" is the honest answer and a different
		// operational problem from a run that genuinely errored.
		// An interim report moves the action through the patch taxonomy
		// (downloading, installing, waiting on a lock) without closing it.
		if res.Progress {
			detail := res.Detail
			if res.Attempt > 1 {
				detail = strings.TrimSpace(fmt.Sprintf("Retry %d. %s", res.Attempt-1, detail))
			}
			if err := s.store.SetAgentActionProgress(ctx, res.AgentID, res.ActionID, res.Status, detail); err != nil {
				s.retryOrTerm(msg, "action progress", err)
				return
			}
			msg.Ack()
			return
		}
		// A survey's answers are the payload, not a side effect of the
		// action closing, so they are stored before the action is finished:
		// a write that fails here must not leave the action recorded as
		// succeeded with nothing behind it.
		if res.Survey != nil {
			if err := s.recordSurveyAnswers(ctx, res); err != nil {
				s.logger.Warn("recording survey answers failed", "agent_id", res.AgentID, "error", err)
				s.retryOrTerm(msg, "survey answers", err)
				return
			}
		}
		// The agent's check after a restart closes the action it left at
		// "pending restart"; it is not a new run, so nothing else fires.
		if res.Verification {
			// A job that restarted the endpoint is watched until it has
			// stayed up (patch_restart_watch.go); its reports go there.
			w, err := s.store.OpenPatchRestartWatch(ctx, res.AgentID, res.ActionID)
			if err != nil {
				s.retryOrTerm(msg, "patch verification", err)
				return
			}
			if w != nil {
				if err := s.consumeWatchedVerification(ctx, res, *w); err != nil {
					s.retryOrTerm(msg, "patch verification", err)
					return
				}
				s.logger.Info("patch job checked after restart", "agent_id", res.AgentID, "action_id", res.ActionID,
					"ok", res.OK, "stability", res.Stability)
				msg.Ack()
				return
			}
			status := "failed"
			switch {
			case res.OK && res.RebootRequired:
				status = "pending_restart"
			case res.OK:
				status = "succeeded"
			}
			status = patchHealthStatus(res, status)
			closed, err := s.store.VerifyPendingRestart(ctx, res.AgentID, res.ActionID, status, safeTruncate(res.Detail, 2000))
			if err != nil {
				s.retryOrTerm(msg, "patch verification", err)
				return
			}
			if closed {
				s.afterRemediation(ctx, res.AgentID)
			}
			switch {
			case closed && status == "degraded":
				s.reportPatchHealthFailure(ctx, res.AgentID, "", res.RunID, status, safeTruncate(res.Detail, 2000))
			case closed && status == "failed":
				s.notify(ctx, "warning", "Patch", "Updates still pending after a restart",
					safeTruncate(strings.TrimSpace(res.Detail), 300), "/patches#deployments")
			}
			s.logger.Info("patch job verified after restart", "agent_id", res.AgentID, "action_id", res.ActionID,
				"status", status, "applied", closed)
			msg.Ack()
			return
		}
		// Evidence: a failure the endpoint reports closes the record
		// too, with the endpoint's reason (evidence_api.go).
		if res.Kind == "evidence" {
			if err := s.evidenceActionResult(ctx, res); err != nil {
				s.retryOrTerm(msg, "evidence result", err)
				return
			}
		}
		status := "failed"
		switch {
		case res.OK && res.Status == proto.PromptExpired && (res.Kind == "end_user_notification" || res.Kind == "survey"):
			// Nobody answered in time, which is neither an answer nor a failure.
			status = proto.PromptExpired
		case res.OK && res.RebootRequired:
			// Installed but not in effect: the endpoint has to restart
			// before the patch counts, and the deployment says so.
			status = "pending_restart"
		case res.OK:
			status = "succeeded"
		case res.TimedOut:
			status = "timed_out"
		}
		// Installed but services broken is its own outcome; a job that
		// restarts the endpoint is pending that restart even when the
		// updates themselves did not need one, and is watched through it.
		status = patchHealthStatus(res, status)
		if status == "succeeded" && s.restartScheduled(ctx, res) {
			status = "pending_restart"
		}
		detail := s.uncheckedProbesNote(ctx, res) + res.Detail
		if res.Attempt > 1 {
			detail = fmt.Sprintf("Retry %d.\n%s", res.Attempt-1, detail)
		}
		if err := s.store.FinishAgentAction(ctx, res.AgentID, res.ActionID, status, detail); err != nil {
			s.logger.Warn("finish action from result failed", "action_id", res.ActionID, "error", err)
			s.retryOrTerm(msg, "action result", err)
			return
		}
		// The answer to a notification about a Reveal finding closes that
		// too; for any other message there is nothing to close.
		if res.Kind == "end_user_notification" {
			state := store.RevealFileDone
			if !res.OK {
				state = store.RevealFileFailed
			}
			if _, err := s.store.FinishRevealFileAction(ctx, res.AgentID, res.ActionID, state, safeTruncate(res.Detail, 2000)); err != nil {
				s.retryOrTerm(msg, "reveal notification answer", err)
				return
			}
		}
		if err := s.watchPatchRestart(ctx, res, status); err != nil {
			s.logger.Warn("watching patch restart failed", "action_id", res.ActionID, "error", err)
			s.retryOrTerm(msg, "patch restart watch", err)
			return
		}
		if res.Kind == "patch_apply" {
			s.afterRemediation(ctx, res.AgentID)
			s.announceRunCompleted(ctx, res.RunID)
		}
		// A run that ends badly goes looking for the operator rather than
		// waiting to be discovered. Success is deliberately silent: a tray
		// that fills up with things that went fine is a tray people stop
		// opening, and then the one that mattered is missed too.
		if status == "degraded" {
			s.reportPatchHealthFailure(ctx, res.AgentID, "", res.RunID, status, res.Detail)
		} else if source, title, link := failedActionNotice(res.Kind, status); title != "" {
			// The notification body is a Postgres text column too, and a
			// patch transcript cut at 300 bytes lands mid-character often.
			detail := safeTruncate(strings.TrimSpace(res.Detail), 300)
			s.notify(ctx, "warning", source, title, detail, link)
		}
		// A Mac's patch job leaves macOS itself to the MDM, which can
		// install it without a user's password; started once the agent's
		// own installs are done so its restart cannot cut them short.
		if res.Kind == "patch_apply" {
			go s.macOSUpdateViaMDM(context.WithoutCancel(ctx), res.AgentID, res.RunID, res.ActionID)
		}
		s.logger.Info("action result recorded", "agent_id", res.AgentID, "run_id", res.RunID,
			"action_id", res.ActionID, "kind", res.Kind, "status", status)
		msg.Ack()
	})
}

// failedActionNotice is how an action that ended badly is announced, or an
// empty title when it is not. Playbooks start on the source and title, so one
// that waits for failed patch runs must not see anything else.
func failedActionNotice(kind, status string) (source, title, link string) {
	switch status {
	case "succeeded", "pending_restart", proto.PromptExpired:
		return "", "", ""
	}
	switch kind {
	case "catalog_install": // whoever asked for it reads the result in Self Service
		return "", "", ""
	case "evidence":
		return "Evidence", "Evidence collection failed on an endpoint", "/hunt#evidence"
	}
	if status == "timed_out" {
		return "Patch", "Patch run timed out on an endpoint", "/patches#deployments"
	}
	return "Patch", "Patch run failed on an endpoint", "/patches#deployments"
}

// recordPatchObservations notes when the fleet first saw each pending
// patch; the "at least N days old" list rule and the superseded flag both
// read from it. Failure here is logged, not retried: the snapshot itself
// is already persisted and the next one will try again.
func (s *Server) recordPatchObservations(ctx context.Context, snap proto.SensorSnapshot) {
	var patches []proto.PatchInfo
	if json.Unmarshal(snap.Data, &patches) != nil || len(patches) == 0 {
		return
	}
	// The one row: this runs on the sensor consumer for every patches
	// snapshot, where reading the whole agents table made ingest O(fleet²).
	os, _, err := s.store.GetAgentOSArch(ctx, snap.AgentID)
	if err != nil || os == "" {
		return
	}
	names := make([]string, 0, len(patches))
	versions := make([]string, 0, len(patches))
	for _, p := range patches {
		names = append(names, p.Name)
		versions = append(versions, p.NewVersion)
	}
	if err := s.store.RecordPatchObservations(ctx, os, names, versions, snap.Timestamp); err != nil {
		s.logger.Warn("record patch observations", "agent_id", snap.AgentID, "error", err)
	}
}
