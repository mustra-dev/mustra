package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

// localBroker finds the broker the agent is connected to at one of this
// machine's own addresses: the agent may reach it through another one, such
// as a public address in front of it, which brokerIsHere cannot tell from
// any other machine's. A broker says which one it is in the line it starts
// every connection with, before TLS or any sign-in.
func localBroker(ctx context.Context, serverID string, brokers []netip.AddrPort, own map[string]bool) error {
	if serverID == "" {
		return nil
	}
	ports := []uint16{4222}
	for _, b := range brokers {
		if !slices.Contains(ports, b.Port()) {
			ports = append(ports, b.Port())
		}
	}
	addrs := []string{"127.0.0.1", "::1"}
	for a := range own {
		if ip, err := netip.ParseAddr(a); err == nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			addrs = append(addrs, a)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found string
		slots = make(chan struct{}, 32)
	)
	for _, a := range addrs {
		for _, p := range ports {
			wg.Add(1)
			go func() {
				defer wg.Done()
				slots <- struct{}{}
				defer func() { <-slots }()
				at := net.JoinHostPort(a, strconv.Itoa(int(p)))
				if brokerIDAt(ctx, at) == serverID {
					mu.Lock()
					found = at
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	if found != "" {
		return fmt.Errorf("mustra's message broker answers at this endpoint's own address %s, so it runs here (or a proxy to it does) and isolating the endpoint could cut every other one off from mustra; nothing was changed", found)
	}
	return nil
}

// brokerIDAt reads the ID of the NATS server at an address, or "".
func brokerIDAt(ctx context.Context, addr string) string {
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	line, err := bufio.NewReaderSize(conn, 32<<10).ReadSlice('\n')
	if err != nil {
		return ""
	}
	rest, ok := bytes.CutPrefix(line, []byte("INFO "))
	var info struct {
		ServerID string `json:"server_id"`
	}
	if !ok || json.Unmarshal(rest, &info) != nil {
		return ""
	}
	return info.ServerID
}

// brokerID is the ID of the broker the agent is connected to, or "".
func (a *Agent) brokerID() string {
	a.deployMu.Lock()
	nc := a.nc
	a.deployMu.Unlock()
	if nc == nil {
		return ""
	}
	return nc.ConnectedServerId()
}
