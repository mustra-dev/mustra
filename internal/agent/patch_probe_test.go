package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func httpProbe(target string) proto.PatchProbe {
	return proto.PatchProbe{ID: "p1", Name: "wiki", Kind: proto.PatchProbeHTTP, Target: target}
}

func TestRunPatchProbeHTTP(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer other.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("all systems ok")) })
	mux.HandleFunc("/down", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "secret stack trace", 503) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", 302) })
	mux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), 302)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", probeMaxBody)))
		_, _ = w.Write([]byte("needle"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	tls := httptest.NewTLSServer(mux)
	defer tls.Close()

	for _, c := range []struct {
		name string
		p    proto.PatchProbe
		edit func(*proto.PatchProbe)
		want string
	}{
		{name: "2xx", p: httpProbe(srv.URL + "/ok")},
		{name: "text", p: httpProbe(srv.URL + "/ok"), edit: func(p *proto.PatchProbe) { p.ExpectText = "systems ok" }},
		{name: "text missing", p: httpProbe(srv.URL + "/ok"), edit: func(p *proto.PatchProbe) { p.ExpectText = "nope" }, want: "expected text"},
		{name: "503", p: httpProbe(srv.URL + "/down"), want: "answered 503"},
		{name: "503 expected", p: httpProbe(srv.URL + "/down"), edit: func(p *proto.PatchProbe) { p.ExpectStatus = 503 }},
		{name: "same host redirect", p: httpProbe(srv.URL + "/moved")},
		{name: "redirect expected", p: httpProbe(srv.URL + "/moved"), edit: func(p *proto.PatchProbe) { p.ExpectStatus = 302 }},
		{name: "other host", p: httpProbe(srv.URL + "/away"), want: "another host"},
		{name: "other host, remote allowed", p: httpProbe(srv.URL + "/away"), edit: func(p *proto.PatchProbe) { p.AllowRemote = true }, want: "another host"},
		{name: "body bound", p: httpProbe(srv.URL + "/big"), edit: func(p *proto.PatchProbe) { p.ExpectText = "needle" }, want: "expected text"},
		{name: "own certificate", p: httpProbe(tls.URL + "/ok")},
		{name: "remote rules check certificates", p: httpProbe(tls.URL + "/ok"), edit: func(p *proto.PatchProbe) { p.AllowRemote = true }, want: "certificate"},
		{name: "credentials", p: httpProbe("http://user:pw@127.0.0.1/"), want: "user name or password"},
		{name: "remote", p: httpProbe("http://192.0.2.1/"), want: "another machine"},
		{name: "tcp remote", p: proto.PatchProbe{Kind: proto.PatchProbeTCP, Target: "192.0.2.1:22"}, want: "another machine"},
		{name: "tcp", p: proto.PatchProbe{Kind: proto.PatchProbeTCP, Target: srv.Listener.Addr().String()}},
		{name: "kind", p: proto.PatchProbe{Kind: "exec", Target: "id"}, want: "http or tcp"},
	} {
		if c.edit != nil {
			c.edit(&c.p)
		}
		err := runPatchProbe(context.Background(), c.p)
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the response leaked into %q", c.name, err)
		}
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if err := runPatchProbe(context.Background(), proto.PatchProbe{Kind: proto.PatchProbeTCP, Target: addr}); err == nil {
		t.Error("a closed port passed")
	}
}

func TestProbeAddressAllowed(t *testing.T) {
	own := map[string]bool{"10.1.2.3": true, "fe80::1": true}
	for _, c := range []struct {
		addr   string
		remote bool
		ok     bool
	}{
		{"127.0.0.1", false, true}, {"::1", false, true}, {"::ffff:127.0.0.1", false, true},
		{"10.1.2.3", false, true}, {"fe80::1%eth0", false, true},
		{"10.1.2.4", false, false}, {"10.1.2.4", true, true}, {"0.0.0.0", true, false},
		{"169.254.169.254", false, false}, {"169.254.169.254", true, false}, {"::ffff:169.254.169.254", true, false},
		{"fe80::2%eth0", true, false}, {"224.0.0.1", true, false}, {"255.255.255.255", true, false},
	} {
		if err := probeAddressAllowed(netip.MustParseAddr(c.addr), own, c.remote); (err == nil) != c.ok {
			t.Errorf("%s remote=%v: %v", c.addr, c.remote, err)
		}
	}
}

// Only a probe that passed before counts, one still starting is waited for,
// and one that failed before is not.
func TestProbesBeforeAndAfter(t *testing.T) {
	probe := func(id string) proto.PatchProbe { return proto.PatchProbe{ID: id, Name: id} }
	down := errors.New("answered 500")
	calls := map[string]int{}
	script := func(answers map[string][]error) prober {
		clear(calls)
		return func(_ context.Context, p proto.PatchProbe) error {
			a := answers[p.ID]
			i := min(calls[p.ID], len(a)-1)
			calls[p.ID]++
			return a[i]
		}
	}
	// One probe at a time, so the script needs no lock.
	run := func(id string, before, after []error) (probeBaseline, proto.PatchProbeResult, int) {
		base := probesBefore(context.Background(), []proto.PatchProbe{probe(id)}, script(map[string][]error{id: before}), noSleep)
		// As kept across a restart.
		raw, err := json.Marshal(healthBaseline{Probes: base})
		if err != nil {
			t.Fatal(err)
		}
		var kept healthBaseline
		if err := json.Unmarshal(raw, &kept); err != nil {
			t.Fatal(err)
		}
		res := probesAfter(context.Background(), kept.Probes, script(map[string][]error{id: after}), noSleep)
		return base[0], res[0], calls[id]
	}
	if _, r, _ := run("fine", []error{nil}, []error{nil}); r.State != proto.PatchProbePassed {
		t.Errorf("fine: %+v", r)
	}
	if b, r, _ := run("slow", []error{down, nil}, []error{down, down, nil}); !b.Passed || r.State != proto.PatchProbePassed {
		t.Errorf("slow start: %+v %+v", b, r)
	}
	if _, r, n := run("broken", []error{nil}, []error{down}); r.State != proto.PatchProbeRegressed || r.Detail != "answered 500" || n != 10 {
		t.Errorf("broken: %+v after %d tries", r, n)
	}
	if _, r, n := run("was down", []error{down}, []error{down}); r.State != proto.PatchProbeFailing || n != 1 {
		t.Errorf("failing before: %+v after %d tries", r, n)
	}
	// Stopping the agent mid-check says nothing about the app.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := probesAfter(ctx, []probeBaseline{{Probe: probe("x"), Passed: true}}, script(map[string][]error{"x": {down}}), sleepCtx)
	if res[0].State != proto.PatchProbeUnchecked {
		t.Errorf("interrupted: %+v", res[0])
	}
}

func TestProbesPastTheLimitAreNotChecked(t *testing.T) {
	probes := make([]proto.PatchProbe, proto.MaxPatchProbes+1)
	ok := func(context.Context, proto.PatchProbe) error { return nil }
	res := probesAfter(context.Background(), probesBefore(context.Background(), probes, ok, noSleep), ok, noSleep)
	if res[proto.MaxPatchProbes-1].State != proto.PatchProbePassed || res[proto.MaxPatchProbes].State != proto.PatchProbeUnchecked {
		t.Fatalf("got %+v", res)
	}
}

func TestDescribeProbes(t *testing.T) {
	regressed, note := describeProbes([]proto.PatchProbeResult{
		{Name: "a", State: proto.PatchProbePassed}, {Name: "b", State: proto.PatchProbeRegressed, Detail: "answered 500"},
		{Name: "c", State: proto.PatchProbeFailing, Detail: "refused"}, {Name: "d", State: "something new"},
	})
	if len(regressed) != 1 || regressed[0] != "b: answered 500" ||
		!strings.Contains(note, "1 application probe(s) passed") || !strings.Contains(note, "not held against them: c") || !strings.Contains(note, "not checked: d") {
		t.Fatalf("%v %q", regressed, note)
	}
	if r, n := describeProbes(nil); r != nil || n != "" {
		t.Fatalf("no probes said %v %q", r, n)
	}
}

// A slow app cannot hold a job past the settling time.
func TestProbesAfterIsBoundedByTheClock(t *testing.T) {
	n := 0
	slow := func(context.Context, proto.PatchProbe) error {
		n++
		time.Sleep(time.Millisecond)
		return errors.New("no")
	}
	probesAfter(context.Background(), []probeBaseline{{Passed: true}}, slow, noSleep)
	if want := int(probeSettleMax/probeSettleInterval) + 1; n > want {
		t.Fatalf("%d tries, want at most %d", n, want)
	}
}
