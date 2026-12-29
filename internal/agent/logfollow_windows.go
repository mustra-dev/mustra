//go:build windows

package agent

import (
	"context"
	"errors"
)

const recorderOS = "windows"

func (l *logReader) follow(ctx context.Context) {
	l.r.followChannel(ctx, channelFollow{
		channel: l.channel,
		query:   eventQuery(l.channel, l.rules.ids),
		handle:  func(e winEvent) { l.see(ctx, e.At, windowsLogFields(e)) },
		opened:  func() { l.state(ctx, nil) },
		failed: func(err error) {
			if errors.Is(err, errEvtChannelNotFound) {
				err = errors.New("this endpoint does not have the log")
			}
			l.state(ctx, err)
		},
		skipped: func(n int) { l.r.countSuppressedN("log", n) },
	})
}
