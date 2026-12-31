package agent

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The subscription hands over one command at a time, and the server waits
// seconds for the answer to most of them. So the ones that can take minutes
// run beside it, or a quarantine would wait for an installer to finish, be
// reported as unanswered, and still happen afterwards.
//
// Those in one lane take turns, in the order they came: two that run operator
// code would otherwise fight over the package manager.
var commandLanes = map[string]string{
	"run_software":       "code",
	"run_enforce":        "code",
	"run_compliance":     "code",
	"test_custom_sensor": "code",
	"update_agent":       "code", // it ends whatever the agent is running

	"cert_csr":         "credentials",
	"cert_install":     "credentials",
	"cert_tailscale":   "credentials",
	"cert_adcs_submit": "credentials",
	"cert_adcs_revoke": "credentials",
	"cert_adcs_ca":     "credentials",
	"trust_root":       "credentials",
	"secret_write":     "credentials",
	"jit_create":       "credentials",
	"jit_remove":       "credentials",
}

// commandDispatcher runs each command in its lane, or at once when it has none.
// One whose turn comes after the server stopped waiting goes to late instead:
// it was reported as unanswered, and may have been sent again since.
func commandDispatcher(ctx context.Context, run func(*gonats.Msg), late func(cmd string, waited time.Duration)) gonats.MsgHandler {
	lanes := map[string]*emitQueue{}
	for _, lane := range commandLanes {
		if lanes[lane] == nil {
			lanes[lane] = newEmitQueue()
		}
	}
	go func() {
		<-ctx.Done()
		for _, q := range lanes {
			q.close()
		}
	}()
	return func(msg *gonats.Msg) {
		var cmd struct {
			Cmd         string `json:"cmd"`
			WaitSeconds int    `json:"wait_seconds"`
		}
		_ = json.Unmarshal(msg.Data, &cmd) // run says what is wrong with it
		q := lanes[commandLanes[cmd.Cmd]]
		if q == nil {
			run(msg)
			return
		}
		queued := time.Now()
		q.add(func() {
			if ctx.Err() != nil {
				return
			}
			if waited := time.Since(queued); cmd.WaitSeconds > 0 && waited.Seconds() > float64(cmd.WaitSeconds) {
				late(cmd.Cmd, waited)
				return
			}
			run(msg)
		})
	}
}

// answerCommand sends a command's result, cut to what the broker carries: an
// answer it refuses reads as an endpoint that did not respond.
func answerCommand(msg *gonats.Msg, result proto.AgentCommandResult, limit int64) error {
	payload, err := json.Marshal(result)
	if err != nil {
		return err
	}
	for keep := len(result.Output); int64(len(payload)) > limit && keep > 0; {
		keep /= 2
		cut := result
		cut.Output = cutMiddle(result.Output, keep)
		if payload, err = json.Marshal(cut); err != nil {
			return err
		}
	}
	if int64(len(payload)) > limit {
		if payload, err = json.Marshal(proto.AgentCommandResult{Error: "the command ran, but its result is larger than the message broker carries"}); err != nil {
			return err
		}
	}
	err = msg.Respond(payload)
	if errors.Is(err, gonats.ErrMsgNoReply) {
		return nil
	}
	return err
}
