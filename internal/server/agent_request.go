package server

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// An agent leaves the broker for a few seconds whenever its credentials are
// renewed or a connection drops, and is back within 4.5 seconds of the first
// attempt (agent: FleetReconnectBackoff). A command sent in that gap used to
// be lost, although the console showed the endpoint as online.
var (
	agentReconnectWait = 6 * time.Second
	agentReconnectPoll = 500 * time.Millisecond
)

// requestAgent sends one command to an endpoint and waits up to wait for its
// reply.
//
// It sends again only on "no responders": the broker's own word that nobody
// was subscribed, so the agent cannot have received the command. A timeout or
// a lost connection says no such thing, and is never retried, because a
// command must not run twice.
func (s *Server) requestAgent(ctx context.Context, agentID, subject string, payload []byte, wait time.Duration) ([]byte, error) {
	giveUp := time.Now().Add(agentReconnectWait)
	checked := false
	for {
		data, err := s.requestAgentOnce(ctx, subject, payload, wait)
		if !errors.Is(err, nats.ErrNoResponders) || time.Now().After(giveUp) {
			return data, err
		}
		// An endpoint that is known to be off is not worth waiting for.
		if !checked {
			if checked = true; !s.recentlySeen(ctx, agentID) {
				return nil, err
			}
		}
		select {
		case <-ctx.Done():
			// Still the honest answer: the command never left.
			return nil, err
		case <-time.After(agentReconnectPoll):
		}
	}
}

func (s *Server) requestAgentOnce(ctx context.Context, subject string, payload []byte, wait time.Duration) ([]byte, error) {
	rctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if s.agentRequest != nil {
		return s.agentRequest(rctx, subject, payload)
	}
	if s.nc == nil {
		return nil, errNoBroker
	}
	msg, err := s.nc.RequestWithContext(rctx, subject, payload)
	if err != nil {
		return nil, err
	}
	return msg.Data, nil
}

// commandAgent is requestAgent on the endpoint's command subject.
func (s *Server) commandAgent(ctx context.Context, agentID string, payload []byte, wait time.Duration) ([]byte, error) {
	return s.requestAgent(ctx, agentID, bnats.Cmd(agentID), payload, wait)
}

// askAgent is commandAgent for a command that is answered at once. An error
// is an endpoint that did not answer, and reads as noReplyReason.
func (s *Server) askAgent(ctx context.Context, agentID string, cmd proto.AgentCommand, wait time.Duration) (res proto.AgentCommandResult, err error) {
	if cmd.Notify != nil || cmd.Survey != nil {
		cmd.SentAt = time.Now().UTC()
	}
	payload, err := json.Marshal(cmd)
	if err != nil {
		return res, err
	}
	raw, err := s.commandAgent(ctx, agentID, payload, wait)
	if err != nil {
		return res, noReply{err}
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return proto.AgentCommandResult{}, errors.New("malformed answer from the endpoint")
	}
	return res, nil
}

type noReply struct{ error }

func (e noReply) Error() string { return "the endpoint did not answer: " + noReplyReason(e.error) }
func (e noReply) Unwrap() error { return e.error }

func (s *Server) recentlySeen(ctx context.Context, agentID string) bool {
	if s.store == nil || s.live == nil {
		return false
	}
	seen, _, err := s.store.AgentLastSeen(ctx, agentID)
	return err == nil && seen != nil && time.Since(*seen) < s.staleAfter()
}

var errNoBroker = errors.New("the server is not connected to the broker")

// mayHaveArrived reports whether a command that was not answered can have
// reached the endpoint all the same.
func mayHaveArrived(err error) bool {
	return !errors.Is(err, nats.ErrNoResponders) && !errors.Is(err, errNoBroker)
}

// unansweredStatus is the outcome of a command that was not answered:
// "failed" when it certainly did nothing, "no_response" when the endpoint may
// have it and act on it all the same.
func unansweredStatus(err error) string {
	if mayHaveArrived(err) {
		return "no_response"
	}
	return "failed"
}

// noReplyReason says what a missing reply means for the operator: whether
// the command certainly did not start, or may have.
func noReplyReason(err error) string {
	switch {
	case errors.Is(err, nats.ErrNoResponders):
		return "its agent is not connected right now, so nothing was started; try again when it is back"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, nats.ErrTimeout):
		return "no answer in time; it may still have received the command, so check the endpoint before sending it again"
	case errors.Is(err, context.Canceled):
		return "the request was ended before an answer came; the endpoint may still have received the command, so check it before sending it again"
	case errors.Is(err, nats.ErrConnectionClosed), errors.Is(err, nats.ErrDisconnected), errors.Is(err, nats.ErrConnectionReconnecting):
		return "the server lost its connection to the broker; the endpoint may have received the command, so check it before sending it again"
	}
	return err.Error()
}
