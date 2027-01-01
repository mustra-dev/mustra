// Package agent implements the mustra endpoint agent: it registers with the
// control plane, heartbeats, publishes host facts, and answers live queries
// — buffering to a local bbolt store whenever NATS is unreachable so no
// data is lost across control-plane outages.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Config controls agent behavior. All fields have sane defaults applied by
// cmd/agent; nothing here is required to be set beyond NATSURL.
type Config struct {
	NATSURL string
	Site    string
	// DataDir is the bbolt identity/outbox FILE, not the directory holding
	// it: cmd/agent appends the filename before constructing this. The name
	// and the comment both said directory, and code that believed them
	// wrote into a path underneath a file. Take filepath.Dir for anything
	// that needs the directory, as the rest of this package does.
	DataDir      string
	AgentVersion string
	// LogLevel is the handler's level, shared with main so a configure
	// command can change verbosity without a restart.
	LogLevel          *slog.LevelVar
	HeartbeatInterval time.Duration
	FactsInterval     time.Duration
	// SensorInterval is how often the processes/services/installed-apps
	// sensors re-collect and publish on their own, independent of live
	// queries. Default: 15 minutes. Adjustable per-sensor at
	// runtime via a mustra.cmd.<id> "set_sensor_interval" command — see
	// internal/agent/sensor_loop.go.
	SensorInterval time.Duration
	// NoContainerUpdateChecks keeps this agent from contacting container
	// registries. It still reports which containers run.
	NoContainerUpdateChecks bool
	// NoContainerImageScan leaves the software inside the images of running
	// containers out of the component scan.
	NoContainerImageScan bool
	// SBOMRoots are the directories the software bill of materials scan
	// searches (sbom.go); empty means the platform's defaults. SBOMExclude
	// adds paths or filepath.Match patterns to leave out. SBOMInterval is
	// how often it scans: zero means not set on this host (daily, or what a
	// client profile says), negative turns scheduled scans off (an operator's
	// request still runs one). What is set here wins over a profile.
	SBOMRoots    []string
	SBOMExclude  []string
	SBOMInterval time.Duration
	// SelfServiceAddr is where the local Self Service window listens. It is
	// a loopback address on purpose — the window is for the person sitting
	// at this machine, and it holds no authorization of its own (the server
	// decides what may be installed). Empty disables the window entirely.
	SelfServiceAddr string
	// NATSCreds authenticate this agent to the control plane and verify the
	// server it is talking to. Empty means an unauthenticated plaintext
	// connection, which is what shipped first and is why anything on the
	// network could issue root commands to the fleet.
	NATSCreds bnats.Creds
	// EnrollToken is an enrollment token given directly (MUSTRA_ENROLL_TOKEN).
	// Usually it is not: the installer writes it to enroll.token beside the
	// identity database, and the agent deletes that file once it has
	// enrolled. See identity.go.
	EnrollToken string
	// UpdatePubKey is the update signing key to pin, when given directly
	// rather than in update-signing.pub.
	UpdatePubKey string
	Logger       *slog.Logger
}

// ErrRestart asks the caller to run the agent again in-process: it has
// just obtained its own credential and must reconnect as itself.
var ErrRestart = errors.New("agent restart requested")

// Agent is one running instance of the mustra endpoint agent.
type Agent struct {
	containers *containerCollector
	stability  stabilityCollector // the crash and restart counts (stability.go)
	// sbomKick asks the SBOM loop for a scan now (the sbom_scan command).
	sbomKick chan struct{}
	// sbomReschedule tells the loop a profile changed the interval.
	sbomReschedule chan struct{}
	// noRemoteCode is inventory-and-patching mode; see noremotecode.go. Read
	// once at start, from a file only an administrator on the endpoint can
	// change.
	noRemoteCode bool
	// unsupported holds the sensors already logged as not supported here.
	unsupported sync.Map
	logs        *logFollow

	// wake relays Wake-on-LAN for the server (wake.go); its rate window
	// lives as long as the agent.
	wakeOnce sync.Once
	wake     *wakeRelay

	deployMu sync.Mutex
	jitMu    sync.Mutex
	jitSwept time.Time // last look of the sweep, which alone uses it
	// quarantineMu serialises quarantine changes (quarantine.go); held for
	// the whole apply-verify-rollback, so a release cannot interleave.
	quarantineMu sync.Mutex
	revealFileMu sync.Mutex // one file action of a Reveal finding at a time
	revealIndex  *revealIndex
	// quarantineBoot is what re-applying a quarantine at start found,
	// held until the durable publisher exists to report it.
	quarantineBoot *proto.AgentActionResult
	// quarantineLapse is why the recorded quarantine was last reported as
	// not in force, "" while it is; guarded by quarantineMu.
	quarantineLapse string
	qhooks          quarantineHooks
	softwareMu      sync.Mutex
	patchJobs       atomic.Int64 // running apply_patches jobs, which outlive their command
	helpMu          sync.Mutex   // the stored help requests (selfservice_help.go)
	deployActive    string
	deployCancel    context.CancelFunc
	cfg             Config
	logger          *slog.Logger
	store           *Store
	settings        agentSettings // client profile settings; see settings.go
	nc              *gonats.Conn
	pub             *durablePublisher
	// watchRefresh nudges the file watcher after a "watch" command.
	watchRefresh chan struct{}
	// historyFlush asks a watcher, by history kind, to record its current
	// window now; it closes the channel it is sent once it has.
	historyFlush map[string]chan chan struct{}
	// notification is the end-user message currently awaiting an answer.
	// One at a time: a stack of competing restart prompts is not something
	// a person can act on, and the newest is the one that matters.
	notification activeNotification
	survey       activeSurvey
	promptsMu    sync.Mutex // orders savePrompts
	netSurvey    netSurveyState
	// yara is the running YARA scan and its queue (yarascan.go).
	yara     yaraState
	branding selfServiceBranding
	// tray records when the tray helper last asked for the current
	// notification. Its poll is its heartbeat: nothing else needs to be
	// registered, and if it stops, this goes stale on its own.
	tray lastSeen
	// saas is SaaS experience monitoring's state (saas.go).
	saas *saasMonitor
	// trayReported keeps a failure to start the helper to one log line
	// rather than one every thirty seconds.
	trayReported lastSeen
	agentID      string
	info         proto.AgentInfo
	// cred is this agent's own credential; nil while it still runs on the
	// legacy shared password (or none, in development).
	cred *agentCredential
	// running counts the goroutines this Run started that have not yet
	// returned; Run does not return until it is zero again.
	running atomic.Int64
	// restartForTest, when set, asks Run to return ErrRestart exactly as a
	// successful legacy self-enrolment does (agent_restart_test.go).
	restartForTest <-chan struct{}
}

// lastSeen is a timestamp several goroutines touch: the Self Service
// server writes it, the notification path reads it.
type lastSeen struct {
	mu sync.RWMutex
	at time.Time
}

func (l *lastSeen) mark() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = time.Now()
}

// reset forgets the last sighting: the tray was just replaced, so the old
// one's polls say nothing about whether a new one is running.
func (l *lastSeen) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.at = time.Time{}
}

// active reports whether it was seen within window.
func (l *lastSeen) active(window time.Duration) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return !l.at.IsZero() && time.Since(l.at) < window
}

// age is how long since it was last seen, or -1 when never. Reported when
// the supervisor decides to start a helper, because "it started another one"
// and "it thinks none is running" are different problems and the number is
// what separates them.
func (l *lastSeen) age() time.Duration {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.at.IsZero() {
		return -1
	}
	return time.Since(l.at)
}

// New constructs an Agent. It does not connect to NATS or open the store —
// call Run for that.
func New(cfg Config) *Agent {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 10 * time.Second
	}
	if cfg.FactsInterval <= 0 {
		cfg.FactsInterval = 60 * time.Second
	}
	if cfg.SensorInterval <= 0 {
		cfg.SensorInterval = 15 * time.Minute
	}
	defaultCommunityApps.logger = cfg.Logger
	a := &Agent{cfg: cfg, logger: cfg.Logger, noRemoteCode: detectNoRemoteCode(), containers: newContainerCollector(!cfg.NoContainerUpdateChecks, cfg.Logger), saas: newSaaSMonitor(), sbomKick: make(chan struct{}, 1), sbomReschedule: make(chan struct{}, 1), logs: newLogFollow()}
	a.revealIndex = &revealIndex{dir: filepath.Join(a.dataDir(), revealIndexDir), logger: a.logger}
	if a.noRemoteCode {
		a.logger.Info("inventory-and-patching mode: this endpoint refuses code from the server")
		noRemoteCodeActive.Store(true)
	}
	return a
}

// Run blocks until ctx is cancelled, running the full agent lifecycle:
// open store → connect NATS → register → subscribe to queries → heartbeat
// and facts loops → outbox flush loop.
func (a *Agent) Run(ctx context.Context) error {
	// Everything this Run starts lives on runCtx, not the caller's ctx. Run
	// can return while ctx is still live — ErrRestart after a legacy agent
	// enrols, and the caller then runs a new Agent in-process — and
	// goroutines on ctx would outlive it: a second set of every loop, using
	// a closed store and connection, and an old Self Service listener
	// holding the port the new one needs.
	stop := ctx
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	var group sync.WaitGroup
	goRun := func(f func()) {
		group.Add(1)
		a.running.Add(1)
		go func() {
			defer group.Done()
			defer a.running.Add(-1)
			f()
		}()
	}
	info, err := localAgentInfo(a.cfg.Site, a.cfg.AgentVersion)
	if err != nil {
		return fmt.Errorf("determine local host info: %w", err)
	}
	a.info = info

	store, err := openStoreOrCopy(a.cfg.DataDir, a.logger)
	if err != nil {
		return fmt.Errorf("open local store: %w", err)
	}
	a.store = store
	a.recordPID()
	a.loadSettings()
	a.watchRefresh = make(chan struct{}, 1)
	a.historyFlush = map[string]chan chan struct{}{"file_events": make(chan chan struct{}), "process_events": make(chan chan struct{})}
	a.loadWatchConfig()
	a.loadLogFollow()
	a.loadBranding()
	restarted := a.loadPrompts(ctx, time.Now(), systemBootTime(ctx))
	defer store.Close()
	// The waits below have no limit of their own (stopwatch.go).
	finished := make(chan struct{})
	defer close(finished)
	go a.releaseStoreOnSlowStop(stop, finished, stopGrace())
	// Reveal does not run in inventory-and-patching mode, so nothing it knew
	// stays; nor does an index that no scan has used for long.
	if a.noRemoteCode {
		_ = a.revealIndex.remove()
	} else {
		a.revealIndex.expire(time.Now())
	}

	// Expired temporary accounts are removed from here, before connecting,
	// so an endpoint that cannot reach the control plane still cleans up.
	// Stopped before the store closes (defers run in reverse).
	jitCtx, stopJIT := context.WithCancel(ctx)
	jitDone := make(chan struct{})
	go func() { defer close(jitDone); a.runJITSweep(jitCtx) }()
	defer func() { stopJIT(); <-jitDone }()

	// A quarantined endpoint is isolated again before it connects; the
	// rules of every backend but Windows Firewall are gone after a restart.
	a.resumeQuarantine(ctx)

	priorID, err := store.LoadAgentID()
	if err != nil {
		return fmt.Errorf("load persisted agent id: %w", err)
	}
	if priorID != "" {
		a.logger.Info("resuming prior identity", "agent_id", priorID)
	}

	// Resume the journal before connecting: a rebooted endpoint can validate
	// local state even when the control plane is temporarily unreachable.
	deployCtx, stopDeploy := context.WithCancel(ctx)
	deployDone := make(chan struct{})
	workerStarted := false
	startDeploy := func() {
		// Jobs accepted before this mode was turned on are dropped rather
		// than left waiting: removing the mode later would otherwise run
		// them, however old they were, at a moment nobody chose. The server
		// sends them again, is refused, and records them as failed.
		if a.noRemoteCode {
			if n, err := a.store.dropDeploys(); err != nil {
				a.logger.Warn("could not drop stored deployments", "error", err)
			} else if n > 0 {
				a.logger.Info("dropped stored deployments: inventory-and-patching mode", "count", n)
			}
			return
		}
		workerStarted = true
		go func() { defer close(deployDone); a.runDeployLoop(deployCtx) }()
	}
	defer func() {
		stopDeploy()
		if workerStarted {
			<-deployDone
		}
	}()
	a.agentID = priorID
	if priorID != "" {
		a.logger = a.logger.With("agent_id", priorID)
		startDeploy()
	}
	natsCreds, err := a.establishIdentity(ctx, priorID)
	if err != nil {
		return err
	}
	if a.cred != nil && priorID != "" && priorID != a.cred.AgentID {
		// The credential names the identity; a database left over from an
		// earlier install does not get to disagree with it.
		a.logger.Warn("the stored identity differs from the enrolled one; adopting the enrolled one",
			"stored", priorID, "enrolled", a.cred.AgentID)
	}
	// The recovery job's liveness beat, before the connect loop below can
	// spin for as long as the broker is unreachable (recovery.go).
	goRun(func() { a.beatWhileRunning(ctx) })
	var nc *gonats.Conn
	var closed chan error
	var lastDiagnosis, lastReenroll time.Time
	for {
		// One for each attempt, so that a failed one says nothing about the
		// connection that is used in the end.
		ended := make(chan error, 1)
		closed = ended
		onClosed := bnats.OnClosed(a.logger, func(err error) { ended <- err })
		nc, err = bnats.ConnectWithCreds(a.cfg.NATSURL, "agent:"+info.Hostname, natsCreds, a.logger, bnats.FleetReconnectBackoff(), onClosed)
		if err == nil {
			break
		}
		if priorID == "" && a.cred == nil {
			return fmt.Errorf("connect to nats: %w", err)
		}
		a.logger.Warn("could not connect to the control plane, retrying", "error", err)
		if a.cred != nil && isAuthRefusal(err) && time.Since(lastReenroll) > time.Minute && a.readEnrollToken() != "" {
			lastReenroll = time.Now()
			err := a.replaceRefusedCredential(ctx, priorID)
			if err == nil {
				natsCreds = a.credentialCreds()
				continue
			}
			if !errors.Is(err, errCredentialAccepted) {
				a.logger.Warn("could not enroll again with the token either", "error", err)
			}
		}
		// A certificate the agent cannot verify gets the detail needed to
		// see why (which CA it trusts, what the server presented), at most
		// every ten minutes so a long outage does not fill the log.
		if isCertificateError(err) && time.Since(lastDiagnosis) > 10*time.Minute {
			lastDiagnosis = time.Now()
			a.logger.Warn("the control plane's certificate did not verify against the agent's CA", tlsDiagnosis(a.cfg.NATSURL, natsCreds.CAFile)...)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	a.deployMu.Lock()
	a.nc = nc
	a.deployMu.Unlock()
	defer nc.Close()
	if a.cred != nil {
		a.dropEnrollToken()
	}
	agentID, err := a.register(ctx, priorID, a.openPromptActions(restarted))
	if errors.Is(err, gonats.ErrConnectionClosed) {
		return a.restartWithoutBroker(ctx, err)
	}
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	if a.cred != nil && agentID != a.cred.AgentID {
		return fmt.Errorf("register: server answered for %s, but this agent is enrolled as %s", agentID, a.cred.AgentID)
	}
	// A self-update waiting to hear that this build started and reached
	// the control plane hears it now (selfupdate_apply.go).
	a.commitPendingUpdate()
	if agentID != priorID {
		if workerStarted {
			if err := store.SaveAgentID(agentID); err != nil {
				return err
			}
			// Not an error: the installer reads an exit as a build that does
			// not run, and puts the previous one back.
			a.logger.Info("this endpoint has a new identity; starting again as it", "was", priorID, "now", agentID)
			return ErrRestart
		}
		a.agentID = agentID
		if err := store.SaveAgentID(agentID); err != nil {
			return fmt.Errorf("persist agent id: %w", err)
		}
		a.logger = a.logger.With("agent_id", agentID)
	}
	if !workerStarted {
		startDeploy()
	}
	a.logger.Info("registered", "hostname", info.Hostname, "os", info.OS, "arch", info.Arch, "site", info.Site)

	js, err := agentJetStream(nc)
	if err != nil {
		return fmt.Errorf("init jetstream: %w", err)
	}
	a.pub = newDurablePublisher(nc, js, store, a.logger)
	a.reportRestarted(ctx, restarted)

	unsub, err := a.subscribeQueries(ctx)
	if err != nil {
		return fmt.Errorf("subscribe to query subjects: %w", err)
	}
	defer unsub()

	// Each holds the latest interval until its loop is free (setInterval).
	intervalChans := map[proto.SensorKind]chan time.Duration{
		proto.SensorProcesses:       make(chan time.Duration, 1),
		proto.SensorServices:        make(chan time.Duration, 1),
		proto.SensorInstalledApps:   make(chan time.Duration, 1),
		proto.SensorPatches:         make(chan time.Duration, 1),
		proto.SensorDisks:           make(chan time.Duration, 1),
		proto.SensorNetwork:         make(chan time.Duration, 1),
		proto.SensorUsers:           make(chan time.Duration, 1),
		proto.SensorHardware:        make(chan time.Duration, 1),
		proto.SensorPrivileges:      make(chan time.Duration, 1),
		proto.SensorNeighbors:       make(chan time.Duration, 1),
		proto.SensorCertificates:    make(chan time.Duration, 1),
		proto.SensorPerformance:     make(chan time.Duration, 1),
		proto.SensorIntegrity:       make(chan time.Duration, 1),
		proto.SensorLocalAdmins:     make(chan time.Duration, 1),
		proto.SensorContainers:      make(chan time.Duration, 1),
		proto.SensorDirectory:       make(chan time.Duration, 1),
		proto.SensorBackups:         make(chan time.Duration, 1),
		proto.SensorSecurityPosture: make(chan time.Duration, 1),
		proto.SensorSBOM:            make(chan time.Duration, 1),
		proto.SensorStability:       make(chan time.Duration, 1),
	}
	// Hotpatching is Windows-only; elsewhere the sensor has no loop, and
	// set_sensor_interval answers "unknown sensor" for it.
	if runtime.GOOS == "windows" {
		intervalChans[proto.SensorHotpatch] = make(chan time.Duration, 1)
	}
	cmdSub, err := a.subscribeCommands(ctx, intervalChans)
	if err != nil {
		return fmt.Errorf("subscribe to command subject: %w", err)
	}
	defer cmdSub.Unsubscribe()

	// Registered after the store and connection defers, so it runs before
	// them: every goroutine below is stopped and waited for while the
	// store and connection they use are still open.
	defer func() {
		cancelRun()
		group.Wait()
	}()

	restartCh := make(chan struct{})
	var restartOnce sync.Once
	goRun(func() { a.legacyEnrollRetryLoop(ctx, agentID, func() { restartOnce.Do(func() { close(restartCh) }) }) })

	goRun(func() { a.pub.runFlushLoop(ctx, 5*time.Second) })
	a.flushQuarantineBootReport(ctx)
	goRun(func() { a.quarantineRefreshLoop(ctx) })
	// Evidence uploads a previous run left part way (evidence.go).
	goRun(func() { a.resumeEvidence(ctx) })
	goRun(func() { a.heartbeatLoop(ctx) })
	goRun(func() { a.telemetryLoop(ctx) })
	// SaaS experience monitoring: the app library for the browser
	// extension, its native messaging host, and its aggregates (saas.go).
	goRun(func() { a.saasLoop(ctx) })
	goRun(func() { a.factsLoop(ctx) })
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorProcesses, a.cfg.SensorInterval, intervalChans[proto.SensorProcesses], func(ctx context.Context) (any, error) {
			return collectProcesses(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorServices, a.cfg.SensorInterval, intervalChans[proto.SensorServices], func(ctx context.Context) (any, error) {
			return collectServices(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorInstalledApps, a.cfg.SensorInterval, intervalChans[proto.SensorInstalledApps], func(ctx context.Context) (any, error) {
			return collectInstalledApps(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorPatches, a.cfg.SensorInterval, intervalChans[proto.SensorPatches], func(ctx context.Context) (any, error) {
			return a.collectPatchesReported(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorDisks, a.cfg.SensorInterval, intervalChans[proto.SensorDisks], func(ctx context.Context) (any, error) {
			return collectDisks(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorNetwork, a.cfg.SensorInterval, intervalChans[proto.SensorNetwork], func(ctx context.Context) (any, error) {
			return collectNetworkInterfaces(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorUsers, a.cfg.SensorInterval, intervalChans[proto.SensorUsers], func(ctx context.Context) (any, error) {
			return collectLoggedInUsers(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorPrivileges, a.cfg.SensorInterval, intervalChans[proto.SensorPrivileges], func(ctx context.Context) (any, error) {
			// Wrapped in a slice because every sensor publishes an array, even
			// the ones with exactly one row. A lone object here read as
			// unparseable to the group/question engine and silently didn't
			// contribute — which is precisely the kind of quiet wrong answer
			// this codebase is meant not to produce.
			info, err := collectPrivileges(ctx)
			if err != nil {
				return nil, err
			}
			return []proto.PrivilegeInfo{info}, nil
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorNeighbors, a.cfg.SensorInterval, intervalChans[proto.SensorNeighbors], func(ctx context.Context) (any, error) {
			return collectNeighbors(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorCertificates, a.cfg.SensorInterval, intervalChans[proto.SensorCertificates], func(ctx context.Context) (any, error) {
			return collectCertificates(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorContainers, a.cfg.SensorInterval, intervalChans[proto.SensorContainers], func(ctx context.Context) (any, error) {
			return a.containers.collect(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorLocalAdmins, a.cfg.SensorInterval, intervalChans[proto.SensorLocalAdmins], func(ctx context.Context) (any, error) {
			return collectLocalAdmins(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorDirectory, a.cfg.SensorInterval, intervalChans[proto.SensorDirectory], func(ctx context.Context) (any, error) {
			return collectDirectory(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorBackups, a.cfg.SensorInterval, intervalChans[proto.SensorBackups], func(ctx context.Context) (any, error) {
			return collectBackups(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorSecurityPosture, a.cfg.SensorInterval, intervalChans[proto.SensorSecurityPosture], func(ctx context.Context) (any, error) {
			return collectSecurityPosture(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorStability, a.cfg.SensorInterval, intervalChans[proto.SensorStability], func(ctx context.Context) (any, error) {
			return a.collectStability(ctx)
		})
	})
	if runtime.GOOS == "windows" {
		goRun(func() {
			a.runSensorLoop(ctx, proto.SensorHotpatch, a.cfg.SensorInterval, intervalChans[proto.SensorHotpatch], func(ctx context.Context) (any, error) {
				return collectHotpatch(ctx)
			})
		})
	}
	shellSub, err := a.subscribeShell(ctx)
	if err != nil {
		return fmt.Errorf("subscribe to shell subject: %w", err)
	}
	defer shellSub.Unsubscribe()

	goRun(func() { a.runSBOMLoop(ctx, intervalChans[proto.SensorSBOM]) })
	goRun(func() { a.runPerformanceSampler(ctx) })
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorPerformance, perfReportEvery, intervalChans[proto.SensorPerformance], func(ctx context.Context) (any, error) {
			return collectPerformance(ctx)
		})
	})
	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorIntegrity, a.cfg.SensorInterval, intervalChans[proto.SensorIntegrity], func(ctx context.Context) (any, error) {
			return collectIntegrity(ctx)
		})
	})
	// The real-time half of file integrity monitoring. It runs alongside the
	// hash sweep above rather than instead of it: the sweep cannot miss a
	// change made while the agent was down, and the watcher cannot wait
	// fifteen minutes to notice one made now.
	goRun(func() { a.runFileWatch(ctx) })
	// The process half of the same idea: the processes sensor is a snapshot
	// on a timer, so anything that runs and exits between two collections
	// never existed as far as the console is concerned — which describes
	// most of what an attacker runs.
	goRun(func() { a.runProcessWatch(ctx) })
	// The recorder: registry, network, DNS and logon events, the third
	// real-time feed. See recorder.go for what each platform can see.
	goRun(func() { a.runRecorder(ctx) })
	if a.cfg.SelfServiceAddr != "" {
		goRun(func() { a.runSelfService(ctx, a.cfg.SelfServiceAddr) })
	}
	// Keep a tray helper running for whoever is signed in. Starting it is
	// the agent's job because only a service holding SYSTEM can get a
	// process across session 0 into somebody's desktop -- and because the
	// agent restarts on every update, this is also what brings the helper
	// back afterwards.
	goRun(func() { a.superviseTray(ctx.Done()) })
	// Ask for Full Disk Access if macOS has not granted it. At startup, so
	// it lands right after an install or update -- the installer restarts
	// the agent as its last act -- and rate-limited to once a day, because
	// an agent can restart for reasons that are not a person's doing.
	// Not tracked: a one-shot that touches neither the store nor the
	// connection, and a slow macOS command in it must not hold up a stop.
	go a.promptFullDiskAccess()
	// Installed Apps on Windows shows the running build, not the version
	// the installer wrote before any self-update.
	syncInstallEntry(a.cfg.AgentVersion)
	// A heartbeat for the recovery job, and once this build has proved
	// itself, the last-known-good copy and the job (recovery.go).
	goRun(func() { a.keepRecoveryReady(ctx) })
	// Operator-authored sensors, pulled from the server rather than
	// configured here, so adding one is a change in a single place.
	goRun(func() { a.runCustomSensorLoop(ctx) })
	goRun(func() { a.followPrompts(ctx) })
	// Patch jobs that were waiting on the restart this start may follow.
	goRun(func() { a.verifyPatchesAfterRestart(ctx) })

	goRun(func() {
		a.runSensorLoop(ctx, proto.SensorHardware, a.cfg.SensorInterval, intervalChans[proto.SensorHardware], func(ctx context.Context) (any, error) {
			return collectHardware(ctx)
		})
	})

	select {
	case <-ctx.Done():
		a.logger.Info("shutting down")
		return nil
	case <-restartCh:
		return ErrRestart
	case err := <-closed:
		return a.restartWithoutBroker(ctx, err)
	case <-a.restartForTest:
		return ErrRestart
	}
}

// restartWithoutBroker has the agent start again after its connection was
// closed for good. It would otherwise run on without hearing a command or
// sending a heartbeat until somebody restarted it. The wait keeps a broker
// that closes every connection from being asked by the whole fleet at once.
func (a *Agent) restartWithoutBroker(ctx context.Context, err error) error {
	wait := brokerClosedWait + rand.N(brokerClosedWait)
	a.logger.Error("the connection to the message broker was closed for good; starting again", "error", err, "in", wait)
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(wait):
		return ErrRestart
	}
}

// brokerClosedWait is a variable so a test need not wait.
var brokerClosedWait = 5 * time.Second

// register sends a RegisterRequest and retries with backoff until it
// succeeds or ctx is cancelled — the server or NATS may not be up yet when
// the agent starts (e.g. both booting together in the compose
// stack).
func (a *Agent) register(ctx context.Context, priorID string, openActions []string) (string, error) {
	subject := bnats.Register()
	if a.cred != nil {
		// Bound to this identity by the subject: the broker lets only this
		// agent publish here.
		priorID = a.cred.AgentID
		subject = bnats.RegisterAgent(priorID)
	}
	req := proto.RegisterRequest{AgentID: priorID, Info: a.info, OpenActions: openActions}
	payload, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("marshal register request: %w", err)
	}

	backoff := time.Second
	const maxBackoff = 15 * time.Second
	for {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		msg, err := a.nc.RequestWithContext(rctx, subject, payload)
		cancel()
		if err == nil {
			var resp proto.RegisterResponse
			if err := json.Unmarshal(msg.Data, &resp); err != nil {
				return "", fmt.Errorf("decode register response: %w", err)
			}
			if resp.AgentID == "" {
				return "", fmt.Errorf("server returned empty agent id")
			}
			return resp.AgentID, nil
		}
		if errors.Is(err, gonats.ErrConnectionClosed) {
			return "", err // for good: trying again cannot help
		}
		a.logger.Warn("registration attempt failed, retrying", "error", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.HeartbeatInterval)
	defer ticker.Stop()
	a.sendHeartbeat(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sendHeartbeat(ctx)
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	hb := proto.Heartbeat{AgentID: a.agentID, Timestamp: time.Now().UTC()}
	payload, err := json.Marshal(hb)
	if err != nil {
		a.logger.Error("marshal heartbeat failed", "error", err)
		return
	}
	if err := a.pub.PublishLatest(ctx, bnats.AgentHeartbeat(a.agentID), payload); err != nil {
		a.logger.Error("heartbeat publish/buffer failed", "error", err)
	}
}

func (a *Agent) factsLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.FactsInterval)
	defer ticker.Stop()
	a.sendFacts(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sendFacts(ctx)
		}
	}
}

func (a *Agent) sendFacts(ctx context.Context) {
	facts, err := collectFacts(ctx, a.agentID, a.info, a.cfg.AgentVersion)
	if err != nil {
		a.logger.Error("collect facts failed", "error", err)
		return
	}
	facts.Settings = a.currentSettings()
	facts.WatchRevision = currentWatch().Revision
	facts.LogFollow = a.logs.status()
	payload, err := json.Marshal(facts)
	if err != nil {
		a.logger.Error("marshal facts failed", "error", err)
		return
	}
	if err := a.pub.PublishLatest(ctx, bnats.AgentFacts(a.agentID), payload); err != nil {
		a.logger.Error("facts publish/buffer failed", "error", err)
	}
}
