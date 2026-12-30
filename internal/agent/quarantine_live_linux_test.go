//go:build linux

package agent

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// These change the firewall of the machine they run on, so run them as root in
// a container of their own, with nft not installed:
//
//	docker run --rm --cap-add NET_ADMIN -e MUSTRA_LIVE_IPTABLES=1 …
//
// Both the iptables that drives nftables and the legacy one are worth a run
// (update-alternatives --set iptables /usr/sbin/iptables-legacy).
func liveIPTables(t *testing.T) (quarantineBackend, func(bin string, args ...string) string) {
	if os.Getenv("MUSTRA_LIVE_IPTABLES") == "" {
		t.Skip("set MUSTRA_LIVE_IPTABLES=1 in a throwaway container")
	}
	run := func(bin string, args ...string) string {
		t.Helper()
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v: %s", bin, args, err, out)
		}
		return string(out)
	}
	be := iptQuarantine{}
	t.Cleanup(func() {
		if err := be.Release(context.Background(), quarantineSaved{}); err != nil {
			t.Error(err)
		}
		for _, bin := range []string{"iptables", "ip6tables"} {
			for _, chain := range []string{"INPUT", "OUTPUT", "FORWARD"} {
				run(bin, "-F", chain)
			}
		}
	})
	return be, run
}

func liveApply(be quarantineBackend, broker string) error {
	return be.Apply(context.Background(), quarantinePlan{Brokers: []netip.AddrPort{netip.MustParseAddrPort(broker)}}, &quarantineSaved{}, func() error { return nil })
}

func jumpsIn(rules string) (n int) { return strings.Count(rules, "-j "+quarantineIPTChainIn) }

func TestLiveIPTablesApplyAndRelease(t *testing.T) {
	be, run := liveIPTables(t)
	run("iptables", "-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
	before, before6 := run("iptables-save", "-t", "filter"), run("ip6tables", "-S")
	for range 3 { // applied again when an address changes
		if err := liveApply(be, "192.0.2.10:4222"); err != nil {
			t.Fatal(err)
		}
	}
	if !be.Present(context.Background()) {
		t.Error("not found after it was applied")
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if rules := run(bin, "-S"); jumpsIn(rules) != 1 {
			t.Errorf("%s:\n%s", bin, rules)
		}
	}
	if err := be.Release(context.Background(), quarantineSaved{}); err != nil {
		t.Fatal(err)
	}
	strip := func(s string) string {
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if strings.HasPrefix(l, "-") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	if after := run("iptables-save", "-t", "filter"); strip(after) != strip(before) {
		t.Errorf("before:\n%s\nafter:\n%s", before, after)
	}
	if after := run("ip6tables", "-S"); after != before6 {
		t.Errorf("IPv6 before:\n%s\nafter:\n%s", before6, after)
	}
}

// What makes the endpoint reachable again has to be noticed.
func TestLiveIPTablesPresent(t *testing.T) {
	be, run := liveIPTables(t)
	for name, undo := range map[string][]string{
		"IPv4 chain emptied":            {"iptables", "-F", quarantineIPTChainIn},
		"IPv4 jump removed":             {"iptables", "-D", "OUTPUT", "-j", quarantineIPTChainOut},
		"IPv6 chain emptied":            {"ip6tables", "-F", quarantineIPTChainOut},
		"IPv6 jump removed":             {"ip6tables", "-D", "INPUT", "-j", quarantineIPTChainIn},
		"something accepted before it":  {"iptables", "-I", "INPUT", "1", "-j", "ACCEPT"},
		"containers let through before": {"iptables", "-I", "FORWARD", "1", "-j", "ACCEPT"},
	} {
		if undo[0] == "ip6tables" && !ipv6Enabled() {
			continue // no IPv6 traffic to let through
		}
		if err := liveApply(be, "192.0.2.10:4222"); err != nil {
			t.Fatal(err)
		}
		if !be.Present(context.Background()) {
			t.Fatalf("%s: not there to begin with", name)
		}
		run(undo[0], undo[1:]...)
		if be.Present(context.Background()) {
			t.Errorf("%s: not noticed", name)
		}
		if err := liveApply(be, "192.0.2.10:4222"); err != nil {
			t.Fatal(err)
		}
		if !be.Present(context.Background()) {
			t.Errorf("%s: applying again did not help", name)
		}
	}
}

// New addresses that cannot be applied leave the old rules in force.
func TestLiveIPTablesFailedChange(t *testing.T) {
	be, run := liveIPTables(t)
	if err := liveApply(be, "192.0.2.10:4222"); err != nil {
		t.Fatal(err)
	}
	real, err := exec.LookPath("iptables-restore")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/iptables-restore", []byte("#!/bin/sh\necho 'no room' >&2\nexit 4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", dir+":"+path)
	if err := liveApply(be, "192.0.2.20:4222"); err == nil {
		t.Fatal("no error")
	}
	t.Setenv("PATH", path)
	if rules := run("iptables", "-S"); jumpsIn(rules) != 1 || !strings.Contains(rules, "192.0.2.10/32") {
		t.Errorf("the endpoint is not isolated any more (%s failed):\n%s", real, rules)
	}
}

// Docker, fail2ban and others hold the lock of the legacy iptables for a
// moment at a time.
func TestLiveIPTablesLock(t *testing.T) {
	be, run := liveIPTables(t)
	if !strings.Contains(run("iptables", "-V"), "legacy") {
		t.Skip("only the legacy iptables has a lock")
	}
	lock := exec.Command("flock", "/run/xtables.lock", "sleep", "3")
	if err := lock.Start(); err != nil {
		t.Fatal(err)
	}
	defer lock.Wait()
	time.Sleep(500 * time.Millisecond)
	if err := liveApply(be, "192.0.2.10:4222"); err != nil {
		t.Errorf("while the lock is held for 3 seconds: %v", err)
	}
}

// MUSTRA_LIVE_BROKER and MUSTRA_LIVE_OTHER are addresses of two nats-servers on
// other machines: the first stays reachable, the second does not, not even over
// a connection that was open before.
func TestLiveIPTablesTraffic(t *testing.T) {
	broker, other := os.Getenv("MUSTRA_LIVE_BROKER"), os.Getenv("MUSTRA_LIVE_OTHER")
	if broker == "" || other == "" {
		t.Skip("set MUSTRA_LIVE_BROKER and MUSTRA_LIVE_OTHER")
	}
	be, _ := liveIPTables(t)
	dial := func(addr string) (net.Conn, error) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			t.Cleanup(func() { c.Close() })
		}
		return c, err
	}
	answers := func(c net.Conn) bool {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("PING\r\n")); err != nil {
			return false
		}
		r := bufio.NewReader(c)
		for {
			l, err := r.ReadString('\n')
			if err != nil || strings.HasPrefix(l, "PONG") {
				return err == nil
			}
		}
	}
	toBroker, err := dial(broker)
	toOther, err2 := dial(other)
	if err != nil || err2 != nil || !answers(toBroker) || !answers(toOther) {
		t.Fatal("not reachable to begin with", err, err2)
	}
	if err := liveApply(be, broker); err != nil {
		t.Fatal(err)
	}
	if !answers(toBroker) {
		t.Error("the open connection to the broker was cut")
	}
	if c, err := dial(broker); err != nil || !answers(c) {
		t.Errorf("a new connection to the broker: %v", err)
	}
	if answers(toOther) {
		t.Error("the open connection to something else still works")
	}
	if _, err := dial(other); err == nil {
		t.Error("a new connection to something else works")
	}
	if err := be.Release(context.Background(), quarantineSaved{}); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(other); err != nil || !answers(c) {
		t.Errorf("not reachable after the release: %v", err)
	}
}
