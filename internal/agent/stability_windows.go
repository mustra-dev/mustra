package agent

import (
	"context"
	"fmt"
	"time"
)

func platformStability() stabilitySources {
	return stabilitySources{crashes: windowsCrashes, restarts: windowsRestarts, bootTime: systemBootTime,
		bootID: func() string { return "" }}
}

func windowsCrashes(ctx context.Context, from, to time.Time, _ map[string]int64) (stabilityReading, error) {
	return windowsLog(ctx, "Application", "Application Error", 1000, from, to, windowsCrash)
}

func windowsRestarts(ctx context.Context, from, to time.Time) (stabilityReading, error) {
	return windowsLog(ctx, "System", "Service Control Manager", 7031, from, to, windowsRestart)
}

func windowsLog(ctx context.Context, channel, provider string, id int, from, to time.Time, read func(winEvent) (stabilityEvent, bool)) (stabilityReading, error) {
	r := stabilityReading{Source: fmt.Sprintf("%s log, %s event %d", channel, provider, id)}
	events, more, err := queryEvents(ctx, channel,
		fmt.Sprintf("*[System[Provider[@Name='%s'] and EventID=%d and %s]]", provider, id, windowsSpan(from, to)), stabilityMaxEvents)
	if err != nil {
		return r, fmt.Errorf("read the %s log: %w", channel, err)
	}
	r.Capped = more
	for _, ev := range events {
		if e, ok := read(ev); ok {
			r.Events = append(r.Events, e)
		}
	}
	return r, nil
}
