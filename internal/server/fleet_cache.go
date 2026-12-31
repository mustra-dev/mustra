package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Views built from every endpoint's stored snapshot of a sensor read and
// decoded the whole fleet each time one was opened. Two things make that
// cheap without making it stale: fleetSensor keeps what it decoded and reads
// again only the snapshots that were replaced, and sharedView lets viewers
// who ask at the same moment wait for one computation.
//
// Neither knows who is asking. What is kept or shared is the same for every
// viewer; a permission or a management-rights scope is applied to it
// afterwards, per request.

const (
	// fleetSensorIdle is how long decoded snapshots are kept after the last
	// view that used them.
	fleetSensorIdle = 10 * time.Minute
	// sharedViewTimeout bounds one computation: it is not tied to a request
	// that could be cancelled.
	sharedViewTimeout = 2 * time.Minute
	// questionPanelMaxAge is how old a dashboard's answer to a saved
	// question may be. Matching decodes every sensor of every endpoint,
	// which cannot be kept in memory, and a dashboard asks per panel.
	questionPanelMaxAge = 3 * time.Second
)

// fleetRow is one endpoint's snapshot of a sensor, decoded. Rows are shared
// between views, so Value is read and never written.
type fleetRow[T any] struct {
	store.SensorVersion
	Value T
}

// fleetSensor keeps every endpoint's latest snapshot of one sensor decoded.
// It is as current as the database at each call.
type fleetSensor[T any] struct {
	mu   sync.Mutex
	rows map[string]decodedSnapshot[T]
	idle *time.Timer
	// shared goes with rows: what their decoder made once for all of them.
	shared *sharedRows
}

type decodedSnapshot[T any] struct {
	version uint32
	value   T
	bad     bool // not decodable
}

// list returns every endpoint that has a usable snapshot, by hostname.
func (f *fleetSensor[T]) list(ctx context.Context, st *store.Store, logger *slog.Logger, sensor proto.SensorKind) ([]fleetRow[T], error) {
	return f.listDecoded(ctx, st, logger, sensor, func(data []byte, _ *sharedRows) (v T, err error) {
		err = json.Unmarshal(data, &v)
		return v, err
	})
}

// listDecoded is list with a decoder of the caller's, always the same one.
func (f *fleetSensor[T]) listDecoded(ctx context.Context, st *store.Store, logger *slog.Logger, sensor proto.SensorKind, decode func([]byte, *sharedRows) (T, error)) ([]fleetRow[T], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.shared == nil {
		f.shared = &sharedRows{}
	}
	versions, err := st.ListSensorVersions(ctx, string(sensor))
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, v := range versions {
		if have, ok := f.rows[v.AgentID]; !ok || have.version != v.Version {
			changed = append(changed, v.AgentID)
		}
	}
	// In parts, so that a first read never holds the whole fleet's raw data
	// next to the decoded copy.
	fresh := map[string]store.SensorSnapshot{}
	next := make(map[string]decodedSnapshot[T], len(versions))
	for ids := range slices.Chunk(changed, 1000) {
		snaps, err := st.SensorSnapshots(ctx, string(sensor), ids)
		if err != nil {
			return nil, err
		}
		read := slices.Collect(maps.Keys(snaps))
		for i, d := range eachSnapshot(read, func(id string) decodedSnapshot[T] {
			var err error
			d := decodedSnapshot[T]{version: snaps[id].Version}
			if d.value, err = decode(snaps[id].Data, f.shared); err != nil {
				logger.Warn("skipping unparsable sensor snapshot", "agent_id", id, "sensor", sensor, "error", err)
				d.bad = true
			}
			return d
		}) {
			next[read[i]] = d
			fresh[read[i]] = store.SensorSnapshot{CollectedAt: snaps[read[i]].CollectedAt}
		}
	}
	out := make([]fleetRow[T], 0, len(versions))
	for _, v := range versions {
		d, ok := next[v.AgentID]
		if ok {
			// It may have been replaced again since the versions were read.
			v.CollectedAt, v.Version = fresh[v.AgentID].CollectedAt, d.version
		} else if have, kept := f.rows[v.AgentID]; kept && have.version == v.Version {
			d = have
			next[v.AgentID] = d
		} else {
			continue // deleted between the two reads
		}
		if !d.bad {
			out = append(out, fleetRow[T]{SensorVersion: v, Value: d.value})
		}
	}
	f.rows = next
	if f.idle == nil {
		f.idle = time.AfterFunc(fleetSensorIdle, f.drop)
	} else {
		f.idle.Reset(fleetSensorIdle)
	}
	return out, nil
}

func (f *fleetSensor[T]) drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows, f.shared = nil, nil
}

// sharedView runs one computation at a time per key and gives its result to
// everybody it is recent enough for.
type sharedView[T any] struct {
	mu   sync.Mutex
	keys map[string]*sharedKey[T]
}

type sharedKey[T any] struct {
	last, running, next *sharedRun[T]
}

type sharedRun[T any] struct {
	started time.Time // set, under the view's lock, when it begins
	done    chan struct{}
	val     T
	err     error
}

// get returns compute's result as of at most maxAge before the call. With a
// maxAge of zero the computation starts after the call, so nothing written
// before it can be missing: callers that arrive while one is running share
// the one after it.
//
// compute gets a context of its own, with nothing in it of the request that
// happened to start it: its result goes to every viewer.
func (v *sharedView[T]) get(ctx context.Context, key string, maxAge time.Duration, compute func(context.Context) (T, error)) (T, error) {
	oldest := time.Now().Add(-maxAge)
	v.mu.Lock()
	if v.keys == nil {
		v.keys = map[string]*sharedKey[T]{}
	}
	k := v.keys[key]
	if k == nil {
		k = &sharedKey[T]{}
		v.keys[key] = k
	}
	var run *sharedRun[T]
	switch {
	case maxAge > 0 && k.last != nil && k.last.started.After(oldest):
		run = k.last
	case k.running == nil:
		run = &sharedRun[T]{done: make(chan struct{})}
		v.start(key, k, run, maxAge, compute)
	case maxAge > 0 && k.running.started.After(oldest):
		run = k.running
	default:
		if k.next == nil {
			k.next = &sharedRun[T]{done: make(chan struct{})}
		}
		run = k.next
	}
	v.mu.Unlock()
	select {
	case <-run.done:
		return run.val, run.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// start begins run. The lock is held.
func (v *sharedView[T]) start(key string, k *sharedKey[T], run *sharedRun[T], maxAge time.Duration, compute func(context.Context) (T, error)) {
	run.started = time.Now()
	k.running = run
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), sharedViewTimeout)
		defer cancel()
		run.val, run.err = computeSafely(ctx, compute)
		v.mu.Lock()
		defer v.mu.Unlock()
		close(run.done)
		k.running, k.last = nil, nil
		if maxAge > 0 && run.err == nil {
			k.last = run
			time.AfterFunc(maxAge, func() { v.forget(key, k, run) })
		}
		if next := k.next; next != nil {
			k.next = nil
			v.start(key, k, next, maxAge, compute)
		} else if k.last == nil {
			delete(v.keys, key)
		}
	}()
}

func (v *sharedView[T]) forget(key string, k *sharedKey[T], run *sharedRun[T]) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k.last != run {
		return
	}
	k.last = nil
	if k.running == nil {
		delete(v.keys, key)
	}
}

// computeSafely turns a panic into an error: net/http recovers one in a
// handler, and here it would end the server.
func computeSafely[T any](ctx context.Context, compute func(context.Context) (T, error)) (val T, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("building the view failed: %v", p)
		}
	}()
	return compute(ctx)
}
