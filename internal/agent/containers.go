package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mustra-dev/mustra/internal/imageregistry"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Containers: what the host's container engines run, read from their APIs
// over their local sockets, and whether each image has an update
// (internal/imageregistry).
//
// The socket rather than the docker command, so a host needs no CLI, and only
// GET requests: this sensor reports and never changes anything. The host's
// own engines are at fixed paths only an administrator can replace; engines
// that belong to a user are found per platform (containers_engines_*.go) and
// are that user's to control, so they are read within tight limits.
var containerSockets = []string{"/var/run/docker.sock", "/run/podman/podman.sock"}

const (
	// Bounds the snapshot on a host that runs an unusual number of
	// containers, or has kept every exited one.
	maxContainersReported = 1000
	maxContainersListed   = 10000
	maxEngineResponse     = 16 << 20
	maxContainerField     = 512

	// A user's engine. The user can put anything behind its socket, so it is
	// bounded in time, in bytes read over all of its answers, and in how much
	// of the snapshot it fills: a snapshot too large to publish would hide
	// the host's own containers.
	userEngineTimeout   = 5 * time.Second
	userEngineBytes     = 4 << 20
	userEngineListed    = 200
	userEngineReported  = 64 << 10
	userEnginesTogether = 256 << 10
	userEnginesTimeout  = 20 * time.Second
	userEnginesAtOnce   = 2
)

// containerEngine is one engine the collector may read.
type containerEngine struct {
	name string // docker or podman
	user string // whose engine it is; "" for the host's
	at   string // where, for the log
	dial func(ctx context.Context) (net.Conn, error)
}

type containerCollector struct {
	sockets []string
	// more finds engines that are not at a fixed path: a user's own, or
	// Docker's named pipe on Windows. Those of a user name that user.
	more    func(*slog.Logger) []containerEngine
	checker *imageregistry.Checker // nil when the host turned update checks off
	// checksOff is a client profile turning them off (settings.go).
	checksOff atomic.Bool
	logger    *slog.Logger

	mu    sync.Mutex
	known map[string]*engineMemory // by engine, while the engine exists
}

// engineMemory is what one engine last listed and how often in a row it has
// failed since.
type engineMemory struct {
	seen   []seenContainer
	failed int
}

// engineGrace is how many collections in a row an engine may refuse
// connections before it counts as switched off, or fail without ever having
// been read before the rest is reported without it.
const engineGrace = 3

// hostEngineTimeout bounds one of several host engines, so that one that
// hangs leaves time for the others.
var hostEngineTimeout = 40 * time.Second

func (c *containerCollector) setChecksOff(off bool) {
	if c != nil {
		c.checksOff.Store(off)
	}
}

func newContainerCollector(checkUpdates bool, logger *slog.Logger) *containerCollector {
	c := &containerCollector{sockets: containerSockets, more: platformEngines, logger: logger}
	if checkUpdates {
		c.checker = imageregistry.New(logger, imageregistry.Options{})
	}
	return c
}

// collect reports every engine that answers. A host engine whose socket
// exists but does not answer is an error, not an empty list, so the server
// keeps the last snapshot rather than showing the containers as gone. A
// user's engine never is one: a user must not be able to stop the host's
// containers from being reported. When only some engines fail, theirs are
// reported as last listed: left out, they would read as removed.
func (c *containerCollector) collect(ctx context.Context) ([]proto.ContainerInfo, error) {
	host, users := c.engines()
	c.forgetAllBut(host, users)
	type answer struct {
		seen []seenContainer
		err  error
	}
	answers := make([]answer, len(host))
	var wg sync.WaitGroup
	for i, e := range host {
		wg.Go(func() {
			ectx := ctx
			if len(host) > 1 {
				var cancel context.CancelFunc
				ectx, cancel = context.WithTimeout(ctx, hostEngineTimeout)
				defer cancel()
			}
			answers[i].seen, answers[i].err = readEngine(ectx, e)
		})
	}
	wg.Wait()
	var seen []seenContainer
	var lastErr, unknown error
	answered := false
	for i, e := range host {
		got, err := answers[i].seen, answers[i].err
		last, failed := c.remember(e, got, err)
		if err == nil {
			answered = true
			seen = append(seen, got...)
			continue
		}
		lastErr = fmt.Errorf("%s: %w", e.at, err)
		refused := errors.Is(err, syscall.ECONNREFUSED)
		switch {
		case last == nil && !refused && failed <= engineGrace:
			unknown = lastErr
		case last != nil && (!refused || failed <= engineGrace):
			seen = append(seen, last...)
		}
		c.logger.Warn("a container engine could not be read", "engine", e.at, "last_known", len(last), "error", err)
	}
	if answered && unknown != nil {
		return nil, unknown
	}
	// Rootless setups turn the host's engine off and often leave its socket
	// file behind; nothing listening there is not a failure to answer.
	if !answered && lastErr != nil && (len(users) == 0 || !errors.Is(lastErr, syscall.ECONNREFUSED)) {
		return nil, lastErr
	}
	if len(seen) > maxContainersReported {
		seen = seen[:maxContainersReported]
	}
	// After the host's own, so they are also last in line for the registries.
	seen = append(seen, c.readUserEngines(ctx, users, maxContainersReported-len(seen))...)
	return c.rate(ctx, seen), nil
}

func engineKey(e containerEngine) string { return e.name + "\x00" + e.user + "\x00" + e.at }

// remember records one reading of an engine and returns what it listed last
// time it answered (nil when it never has) and how often in a row it failed.
func (c *containerCollector) remember(e containerEngine, got []seenContainer, err error) ([]seenContainer, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.known == nil {
		c.known = map[string]*engineMemory{}
	}
	m := c.known[engineKey(e)]
	if m == nil {
		m = &engineMemory{}
		c.known[engineKey(e)] = m
	}
	if err == nil {
		m.seen, m.failed = append([]seenContainer{}, got...), 0
		return m.seen, 0
	}
	m.failed++
	return m.seen, m.failed
}

// forgetAllBut drops the engines that no longer exist.
func (c *containerCollector) forgetAllBut(lists ...[]containerEngine) {
	exists := map[string]bool{}
	for _, l := range lists {
		for _, e := range l {
			exists[engineKey(e)] = true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.known, func(k string, _ *engineMemory) bool { return !exists[k] })
}

func (c *containerCollector) engines() (host, users []containerEngine) {
	found := map[string]bool{}
	if c.more != nil {
		for _, e := range c.more(c.logger) {
			if e.user == "" {
				host = append(host, e)
			} else {
				users = append(users, e)
				found[e.at] = true
			}
		}
	}
	for _, sock := range c.sockets {
		if fi, err := os.Stat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 {
			continue
		}
		// Podman's docker compatibility package links one path to the other,
		// and Docker Desktop its default socket to the user's, which stays
		// the user's: it is listed once, and as theirs.
		real, err := filepath.EvalSymlinks(sock)
		if err != nil || found[real] {
			continue
		}
		found[real] = true
		name := "docker"
		if strings.Contains(real, "podman") {
			name = "podman"
		}
		host = append(host, containerEngine{name: name, at: sock, dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}})
	}
	return host, users
}

// readUserEngines reads the engines of users, a few at a time so that one
// that stalls does not use up everybody's share of the time.
func (c *containerCollector) readUserEngines(ctx context.Context, users []containerEngine, room int) []seenContainer {
	if len(users) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, userEnginesTimeout)
	defer cancel()
	results := make([][]seenContainer, len(users))
	slots := make(chan struct{}, userEnginesAtOnce)
	var wg sync.WaitGroup
	for i, e := range users {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ectx, cancel := context.WithTimeout(ctx, userEngineTimeout)
			defer cancel()
			got, err := readEngine(ectx, e)
			if err != nil {
				c.logger.Warn("a user's container engine could not be read", "engine", e.name, "user", e.user, "error", err)
			}
			// Reported as last listed for a while; not for good, as nobody
			// but the user could repair it.
			if last, failed := c.remember(e, got, err); failed <= engineGrace {
				results[i] = last
			}
		})
	}
	wg.Wait()
	var out []seenContainer
	total := 0
	for i, got := range results {
		size := 0
		for _, s := range got {
			raw, err := json.Marshal(s.info)
			if err != nil {
				continue
			}
			size += len(raw)
			if len(out) >= room || size > userEngineReported || total+size > userEnginesTogether {
				c.logger.Warn("not every container of a user's engine is reported", "engine", users[i].name, "user", users[i].user)
				size -= len(raw)
				break
			}
			out = append(out, s)
		}
		total += size
	}
	return out
}

// seenContainer is a container and its image's digests at the registry.
type seenContainer struct {
	info    proto.ContainerInfo
	digests []string // repo@sha256:... as the engine lists them
}

// rate asks the registries about every image in use, then concludes per
// container: two containers of one tag can be running different images.
func (c *containerCollector) rate(ctx context.Context, seen []seenContainer) []proto.ContainerInfo {
	checker := c.checker
	if c.checksOff.Load() {
		checker = nil
	}
	if checker != nil {
		refs := make([]imageregistry.Ref, 0, len(seen))
		for _, s := range seen {
			if ref, err := imageregistry.ParseRef(s.info.Image); err == nil && ref.Digest == "" {
				refs = append(refs, ref)
			}
		}
		checker.Refresh(ctx, refs)
	}
	out := make([]proto.ContainerInfo, 0, len(seen))
	for _, s := range seen {
		info := s.info
		imageregistry.Rate(&info, s.digests, checker)
		out = append(out, info)
	}
	return out
}

// engineClient speaks to one engine, within its byte allowance.
type engineClient struct {
	http    *http.Client
	perCall int64
	left    int64 // over all answers; negative for no such bound
}

func newEngineClient(e containerEngine) *engineClient {
	c := &engineClient{perCall: maxEngineResponse, left: -1, http: &http.Client{
		Transport: &http.Transport{
			DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return e.dial(ctx) },
			MaxResponseHeaderBytes: 64 << 10,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if e.user != "" {
		c.left = userEngineBytes
	}
	return c
}

type engineContainer struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
}

func readEngine(ctx context.Context, e containerEngine) ([]seenContainer, error) {
	client := newEngineClient(e)
	defer client.http.CloseIdleConnections()
	limit := maxContainersListed
	if e.user != "" {
		limit = userEngineListed
	}
	listed, err := client.list(ctx, limit)
	if err != nil {
		return nil, err
	}
	// Running ones first, so the bound drops the exited ones.
	slices.SortStableFunc(listed, func(a, b engineContainer) int {
		if ar, br := a.State == "running", b.State == "running"; ar != br {
			if ar {
				return -1
			}
			return 1
		}
		return cmp.Compare(containerName(a), containerName(b))
	})
	if len(listed) > maxContainersReported {
		listed = listed[:maxContainersReported]
	}
	digestsByImage, labelsByImage := map[string][]string{}, map[string]map[string]string{}
	out := make([]seenContainer, 0, len(listed))
	for _, l := range listed {
		digests, known := digestsByImage[l.ImageID]
		if !known && l.ImageID != "" {
			var image struct {
				RepoDigests []string `json:"RepoDigests"`
				Config      struct {
					Labels map[string]string `json:"Labels"`
				} `json:"Config"`
			}
			// A failure leaves no digests, which reports the container as
			// not checked rather than guessing.
			if err := client.get(ctx, "/images/"+url.PathEscape(l.ImageID)+"/json", &image); err == nil {
				digests = image.RepoDigests
				labelsByImage[l.ImageID] = image.Config.Labels
			}
			digestsByImage[l.ImageID] = digests
		}
		labels := labelsByImage[l.ImageID]
		out = append(out, seenContainer{digests: digests, info: proto.ContainerInfo{
			ID:             truncateID(l.ID),
			Name:           boundField(containerName(l)),
			Image:          boundField(configuredImage(ctx, client, l)),
			Engine:         e.name,
			EngineUser:     boundField(e.user),
			State:          boundField(l.State),
			Status:         boundField(l.Status),
			ComposeProject: boundField(l.Labels["com.docker.compose.project"]),
			ComposeService: boundField(l.Labels["com.docker.compose.service"]),
			ComposeFile:    boundField(l.Labels["com.docker.compose.project.config_files"]),
			Source:         boundField(labels["org.opencontainers.image.source"]),
			ImageVersion:   boundField(labels["org.opencontainers.image.version"]),
		}})
	}
	return out, nil
}

// configuredImage is the reference the container was created from. Once its
// tag has moved to a newer pull, the list shows the old image's ID instead,
// and that container is exactly the one that needs its tag known.
func configuredImage(ctx context.Context, client *engineClient, l engineContainer) string {
	if !imageregistry.ImageIDRe.MatchString(l.Image) {
		return l.Image
	}
	var inspected struct {
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
	}
	if err := client.get(ctx, "/containers/"+url.PathEscape(l.ID)+"/json", &inspected); err != nil || inspected.Config.Image == "" {
		return l.Image
	}
	return inspected.Config.Image
}

// request sends one GET for an answer the caller bounds itself.
func (c *engineClient) request(ctx context.Context, path string) (*http.Response, error) {
	// The host is ignored: the transport always dials the socket.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("container engine answered %d", resp.StatusCode)
	}
	return resp, nil
}

// open sends one GET and hands back the answer, cut off at the allowance.
func (c *engineClient) open(ctx context.Context, path string) (io.Reader, func(), error) {
	resp, err := c.request(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	limit := c.perCall
	if c.left >= 0 {
		limit = min(limit, c.left)
	}
	lr := &io.LimitedReader{R: resp.Body, N: limit}
	return lr, func() {
		if c.left >= 0 {
			c.left -= limit - lr.N
		}
		resp.Body.Close()
	}, nil
}

func (c *engineClient) get(ctx context.Context, path string, into any) error {
	body, done, err := c.open(ctx, path)
	if err != nil {
		return err
	}
	defer done()
	if err := json.NewDecoder(body).Decode(into); err != nil {
		return errors.Join(errors.New("container engine answer not readable"), err)
	}
	return nil
}

// list reads the containers one at a time, up to limit: a few megabytes of
// empty objects would otherwise become hundreds of megabytes of structs.
func (c *engineClient) list(ctx context.Context, limit int) ([]engineContainer, error) {
	body, done, err := c.open(ctx, "/containers/json?all=1")
	if err != nil {
		return nil, err
	}
	defer done()
	unreadable := errors.New("container engine answer not readable")
	dec := json.NewDecoder(body)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.Join(unreadable, err)
	}
	var out []engineContainer
	for len(out) < limit && dec.More() {
		var one engineContainer
		if err := dec.Decode(&one); err != nil {
			return nil, errors.Join(unreadable, err)
		}
		out = append(out, one)
	}
	if len(out) < limit {
		if _, err := dec.Token(); err != nil { // the closing bracket: not a list cut short
			return nil, errors.Join(unreadable, err)
		}
	}
	return out, nil
}

func containerName(l engineContainer) string {
	if len(l.Names) == 0 {
		return truncateID(l.ID)
	}
	return strings.TrimPrefix(l.Names[0], "/")
}

func truncateID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func boundField(s string) string {
	if len(s) > maxContainerField {
		return strings.ToValidUTF8(s[:maxContainerField], "")
	}
	return s
}
