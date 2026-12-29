package agent

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"
)

// The parsers are tested on written samples; this reads the machine the tests
// run on, so that a query Windows refuses or a listing macOS words another way
// fails here and not on an endpoint. Nothing is changed.
func TestStabilityAndGatewaysOnThisMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	src, now := platformStability(), time.Now()
	for name, read := range map[string]func() (stabilityReading, error){
		"crashes": func() (stabilityReading, error) {
			return src.crashes(ctx, now.Add(-stabilityWindow), now, map[string]int64{})
		},
		"restarts": func() (stabilityReading, error) { return src.restarts(ctx, now.Add(-stabilityWindow), now) },
	} {
		r, err := read()
		t.Logf("%s: source %q, %d events, %d counters, capped %v, error %v", name, r.Source, len(r.Events), len(r.Counters), r.Capped, err)
		// Only Windows always has both logs. The others may rightly say no.
		if err != nil && runtime.GOOS == "windows" {
			t.Errorf("%s: %v", name, err)
		}
		for _, e := range r.Events {
			if e.Name == "" || e.At.IsZero() {
				t.Errorf("%s: an event without a name or time: %v", name, e.At)
			}
		}
	}
	ifaces, err := collectNetworkInterfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gateways, macs := 0, 0
	for _, i := range ifaces {
		for _, g := range i.Gateways {
			gateways++
			if g.MAC != "" {
				macs++
			}
		}
	}
	t.Logf("%d default routes, %d gateways reported, %d with a MAC address", len(defaultRoutes(ctx)), gateways, macs)
	if len(defaultRoutes(ctx)) > 0 && gateways == 0 {
		t.Error("the default routes name no interface the sensor lists")
	}
	if gateways == 0 && os.Getenv("CI") != "" && runtime.GOOS != "linux" {
		t.Error("a CI machine reaches the network, but no gateway was found")
	}
}
