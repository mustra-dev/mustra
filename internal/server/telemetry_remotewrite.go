package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/klauspost/compress/snappy"
)

// Prometheus remote_write: a protobuf WriteRequest, snappy-compressed,
// POSTed with the 0.1.0 protocol headers. The message is small enough to
// encode by hand:
//
//	WriteRequest { repeated TimeSeries timeseries = 1; }
//	TimeSeries   { repeated Label labels = 1; repeated Sample samples = 2; }
//	Label        { string name = 1; string value = 2; }
//	Sample       { double value = 1; int64 timestamp = 2; }

func encodeWriteRequest(series []telemetrySeries) []byte {
	var out []byte
	for _, s := range series {
		var ts []byte
		ts = appendLabel(ts, "__name__", s.Name)
		for _, kv := range s.Labels {
			ts = appendLabel(ts, kv[0], kv[1])
		}
		var smp []byte
		smp = append(smp, 0x09) // field 1, fixed64
		smp = binary.LittleEndian.AppendUint64(smp, math.Float64bits(s.Value))
		smp = append(smp, 0x10) // field 2, varint
		smp = binary.AppendUvarint(smp, uint64(s.TimeMs))
		ts = appendBytesField(ts, 2, smp)
		out = appendBytesField(out, 1, ts)
	}
	return out
}

func appendLabel(b []byte, name, value string) []byte {
	var l []byte
	l = appendBytesField(l, 1, []byte(name))
	l = appendBytesField(l, 2, []byte(value))
	return appendBytesField(b, 1, l)
}

func appendBytesField(b []byte, field int, v []byte) []byte {
	b = binary.AppendUvarint(b, uint64(field<<3|2))
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// remoteWriteError says whether a failed write is worth retrying: a
// server error or no answer is, a rejected request (bad samples) is not.
type remoteWriteError struct {
	status int
	msg    string
	// final: the request was never sent (a URL the allowlist refuses), so
	// retrying cannot help until the settings change.
	final bool
}

func (e remoteWriteError) Error() string {
	if e.status == 0 {
		return e.msg
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, e.msg)
}

func (e remoteWriteError) retryable() bool {
	return !e.final && (e.status == 0 || e.status == 429 || e.status >= 500)
}

func (s *Server) remoteWrite(ctx context.Context, url, username, secret string, series []telemetrySeries) error {
	// The receiver is operator-configured, so it goes through the same
	// guard as webhooks: an internal host (an in-house Prometheus) must be
	// on the internal destinations allowlist, and only then may it use
	// plain http.
	client, allowed := s.webhookClient(ctx)
	if err := checkWebhookURL(url, allowed); err != nil {
		return remoteWriteError{msg: err.Error(), final: true}
	}
	body := snappy.Encode(nil, encodeWriteRequest(series))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return remoteWriteError{msg: err.Error()}
	}
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	req.Header.Set("User-Agent", "mustra")
	switch {
	case username != "":
		req.SetBasicAuth(username, secret)
	case secret != "":
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return remoteWriteError{msg: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return remoteWriteError{status: resp.StatusCode, msg: strings.TrimSpace(string(msg))}
}

// telemetryMaxSeries bounds one remote_write request, unless a single batch
// holds more. Receivers refuse bodies over a size of their own, and what
// queued up during an outage can be far over it.
const telemetryMaxSeries = 10000

// telemetrySendLoop drains the queue to remote_write: the batches that
// arrived since the last send go together, as soon as one arrives, in as
// few requests as telemetryMaxSeries allows. A write that fails for a
// retryable reason is retried with backoff, with what was still to be sent;
// the batches of one the receiver rejects are dropped and counted.
func (s *Server) telemetrySendLoop(ctx context.Context) {
	backoff := time.Second
	for {
		h := s.telemetry
		t, err := s.readTelemetrySettings(ctx)
		if err != nil {
			// Not known to be off: what is queued waits for an answer.
			s.logger.Warn("read telemetry settings failed", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		on := t.Metrics.Enabled && t.RemoteWrite.Enabled && t.RemoteWrite.URL != ""
		h.mu.Lock()
		h.enabled = on
		if !on {
			h.queue = nil
		}
		batch := h.queue
		h.queue = nil
		interval := time.Duration(t.Metrics.IntervalSeconds) * time.Second
		upDue := on && time.Since(h.lastUp) >= interval
		h.mu.Unlock()
		if on && (len(batch) > 0 || upDue) {
			secret := ""
			stored, err := s.store.GetSetting(ctx, settingTelemetryRemoteWriteSecret)
			if stored != "" {
				secret, _ = s.openSetting(settingTelemetryRemoteWriteSecret, stored)
			}
			var endpoints map[string]telemetryEndpoint
			if err == nil {
				endpoints, err = s.telemetryEndpoints(ctx, t)
			}
			if err != nil {
				err = remoteWriteError{msg: "reading the endpoints: " + err.Error()} // retried like an unreachable receiver
			}
			var up []telemetrySeries
			if upDue && err == nil {
				up = upSeries(endpoints, h.lastReceived(), time.Now())
			}
			retry := false
			for first := true; !retry && (first || len(batch) > 0); first = false {
				n, series := 0, up
				for n < len(batch) {
					var more []telemetrySeries
					if ep, ok := endpoints[batch[n].AgentID]; ok && ep.InScope {
						more = expandBatch(batch[n].Batch, ep.Labels, t.Metrics.SystemdFailedOnly)
					}
					if len(series) > 0 && len(series)+len(more) > telemetryMaxSeries {
						break
					}
					series = append(series, more...)
					n++
				}
				up = nil
				if err == nil {
					err = s.remoteWrite(ctx, t.RemoteWrite.URL, t.RemoteWrite.Username, secret, series)
				}
				now := time.Now().UTC()
				h.mu.Lock()
				if err == nil {
					if first && upDue {
						h.lastUp = now
					}
					h.stats.BatchesSent += int64(n)
					h.stats.SeriesSent += int64(len(series))
					h.stats.LastSentAt = &now
					backoff = time.Second
				} else {
					h.stats.LastError, h.stats.LastErrorAt = err.Error(), &now
					if rw, ok := err.(remoteWriteError); ok && rw.retryable() {
						// Back to the front of the queue, within its bound.
						retry = true
						h.queue = append(batch, h.queue...)
						if over := len(h.queue) - telemetryMaxQueue; over > 0 {
							h.queue = h.queue[over:]
							h.stats.BatchesDropped += int64(over)
						}
					} else {
						h.stats.BatchesDropped += int64(n)
					}
				}
				h.mu.Unlock()
				batch, err = batch[n:], nil
			}
			if retry {
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
			// Let the rest of a round arrive: agents on the same interval
			// report within seconds of each other, and one request for all
			// of them beats one each.
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		case <-time.After(min(30*time.Second, time.Duration(t.Metrics.IntervalSeconds)*time.Second)):
			// Up series are due even when no endpoint reports at all.
		}
	}
}
