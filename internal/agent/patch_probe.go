package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Application probes around a patch job (proto.PatchProbe). They run as the
// agent, so they are kept to what a check needs: one GET or connection at a
// time per probe, no credentials, no proxy, nothing of the response sent
// back, and by default no address but the endpoint's own, judged by the
// address connected to and not by the name.

const (
	probeTimeout = 10 * time.Second
	probeMaxBody = 1 << 20
	// probeSettleMax is how long an app gets to answer again after the
	// updates. With the services' own two minutes it stays inside the
	// server's patchStabilityGrace.
	probeSettleMax      = 90 * time.Second
	probeSettleInterval = 10 * time.Second
	probeMaxRedirects   = 5
)

// probeBaseline is a probe and what it said before the job.
type probeBaseline struct {
	Probe  proto.PatchProbe `json:"probe"`
	Passed bool             `json:"passed"`
	Detail string           `json:"detail,omitempty"`
}

type prober func(ctx context.Context, p proto.PatchProbe) error

// probesBefore runs the probes ahead of a job. One that fails gets a second
// try, so a single slow answer does not leave the app unguarded.
func probesBefore(ctx context.Context, probes []proto.PatchProbe, run prober, sleep func(context.Context, time.Duration) error) []probeBaseline {
	out := make([]probeBaseline, len(probes))
	eachProbe(len(probes), func(i int) {
		out[i].Probe = probes[i]
		if i >= proto.MaxPatchProbes {
			out[i].Detail = fmt.Sprintf("an endpoint runs at most %d probes", proto.MaxPatchProbes)
			return
		}
		err := run(ctx, probes[i])
		if err != nil && sleep(ctx, 2*time.Second) == nil {
			err = run(ctx, probes[i])
		}
		if out[i].Passed = err == nil; err != nil {
			out[i].Detail = err.Error()
		}
	})
	return out
}

// probesAfter runs them again, giving an app that is still starting until
// probeSettleMax. Only one that passed before can be a regression.
func probesAfter(ctx context.Context, base []probeBaseline, run prober, sleep func(context.Context, time.Duration) error) []proto.PatchProbeResult {
	out := make([]proto.PatchProbeResult, len(base))
	eachProbe(len(base), func(i int) {
		b := base[i]
		out[i] = proto.PatchProbeResult{ID: b.Probe.ID, Name: b.Probe.Name, State: proto.PatchProbePassed}
		if i >= proto.MaxPatchProbes {
			out[i].State, out[i].Detail = proto.PatchProbeUnchecked, b.Detail
			return
		}
		err := run(ctx, b.Probe)
		// One that failed before is not waited for.
		for waited := time.Duration(0); err != nil && b.Passed && waited < probeSettleMax; {
			if serr := sleep(ctx, probeSettleInterval); serr != nil {
				out[i].State, out[i].Detail = proto.PatchProbeUnchecked, "the check was interrupted"
				return
			}
			asked := time.Now()
			err = run(ctx, b.Probe)
			waited += probeSettleInterval + time.Since(asked)
		}
		switch {
		case err == nil:
		case b.Passed:
			out[i].State, out[i].Detail = proto.PatchProbeRegressed, err.Error()
		default:
			out[i].State, out[i].Detail = proto.PatchProbeFailing, err.Error()
		}
	})
	return out
}

func eachProbe(n int, f func(i int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() { defer wg.Done(); f(i) }()
	}
	wg.Wait()
}

// probesUnchecked says for every probe why it was not run after the job.
func probesUnchecked(base []probeBaseline, why string) []proto.PatchProbeResult {
	var out []proto.PatchProbeResult
	for _, b := range base {
		out = append(out, proto.PatchProbeResult{ID: b.Probe.ID, Name: b.Probe.Name, State: proto.PatchProbeUnchecked, Detail: why})
	}
	return out
}

// describeProbes splits results into what stopped working, for the line a
// failed job leads with, and a note about the rest.
func describeProbes(rs []proto.PatchProbeResult) (regressed []string, note string) {
	var failing, unchecked []string
	passed := 0
	for _, r := range rs {
		switch r.State {
		case proto.PatchProbePassed:
			passed++
		case proto.PatchProbeRegressed:
			regressed = append(regressed, r.Name+": "+r.Detail)
		case proto.PatchProbeFailing:
			failing = append(failing, r.Name+" ("+r.Detail+")")
		default:
			unchecked = append(unchecked, r.Name+" ("+r.Detail+")")
		}
	}
	var notes []string
	if passed > 0 {
		notes = append(notes, fmt.Sprintf("%d application probe(s) passed.", passed))
	}
	if len(failing) > 0 {
		notes = append(notes, "Failing before the updates too, so not held against them: "+strings.Join(failing, "; ")+".")
	}
	if len(unchecked) > 0 {
		notes = append(notes, "Application probes not checked: "+strings.Join(unchecked, "; ")+".")
	}
	return regressed, strings.Join(notes, " ")
}

// runPatchProbe asks once. nil is a pass; an error says what was wrong
// without quoting the response.
func runPatchProbe(ctx context.Context, p proto.PatchProbe) error {
	if err := p.Check(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: probeTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return probeAddressAllowed(ap.Addr(), ownAddresses(), p.AllowRemote)
	}}
	if p.Kind == proto.PatchProbeTCP {
		c, err := dialer.DialContext(ctx, "tcp", p.Target)
		if err != nil {
			return probeError(err)
		}
		return c.Close()
	}
	start, err := url.Parse(p.Target)
	if err != nil {
		return err
	}
	tr := &http.Transport{
		// No proxy: the probe is for this app at this address.
		Proxy: nil, DialContext: dialer.DialContext, DisableKeepAlives: true,
		TLSHandshakeTimeout: probeTimeout, ResponseHeaderTimeout: probeTimeout, MaxResponseHeaderBytes: 64 << 10,
		// On its own addresses there is nobody in between, and an app's
		// certificate rarely names localhost.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !p.AllowRemote}, //nolint:gosec
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		switch {
		case p.ExpectStatus >= 300 && p.ExpectStatus < 400:
			return http.ErrUseLastResponse
		case !strings.EqualFold(req.URL.Hostname(), start.Hostname()):
			return errProbeRedirect
		case req.URL.User != nil:
			return errors.New("it redirects to an address with credentials in it")
		case len(via) > probeMaxRedirects:
			return errors.New("it redirects too many times")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "mustra-probe")
	resp, err := client.Do(req)
	if err != nil {
		return probeError(err)
	}
	defer resp.Body.Close()
	if want := p.ExpectStatus; want != 0 && resp.StatusCode != want {
		return fmt.Errorf("answered %d, not %d", resp.StatusCode, want)
	} else if want == 0 && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		return fmt.Errorf("answered %d", resp.StatusCode)
	}
	if p.ExpectText != "" {
		body, err := io.ReadAll(io.LimitReader(resp.Body, probeMaxBody))
		if !bytes.Contains(body, []byte(p.ExpectText)) {
			if err != nil {
				return fmt.Errorf("reading the answer: %w", probeError(err))
			}
			return errors.New("the answer does not contain the expected text")
		}
	}
	return nil
}

var (
	errProbeRedirect = errors.New("it redirects to another host, which a probe does not follow")
	errProbeRemote   = errors.New("that address is another machine, and this probe may reach only the endpoint itself")
)

// probeAddressAllowed is asked for every address a probe connects to, after
// the name was resolved. Link-local addresses are never reached: on a cloud
// machine one of them hands out credentials.
func probeAddressAllowed(ip netip.Addr, own map[string]bool, remote bool) error {
	ip = ip.Unmap()
	if ip.IsLoopback() || own[ip.WithZone("").String()] {
		return nil
	}
	if !remote {
		return errProbeRemote
	}
	if ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("a probe does not connect to link-local, multicast or broadcast addresses")
	}
	return nil
}

// probeError shortens a connection error to its cause, without the address
// it repeats.
func probeError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	for _, known := range []error{errProbeRemote, errProbeRedirect} {
		if errors.Is(err, known) {
			return known
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("no answer within %s", probeTimeout)
	}
	return errors.New(truncateString(err.Error(), 200))
}
