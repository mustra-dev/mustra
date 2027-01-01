package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// subscribePatchListQueries answers an agent's "what repos should I scope
// my patch scan/apply to" request — the agent-initiated counterpart to
// subscribeRegister, since this is driven by the agent's own sensor timer
// rather than something the server pushes. One wildcard subscription
// covers every agent; the agent ID comes off the end of the subject.
func (s *Server) subscribePatchListQueries(ctx context.Context) (*gonats.Subscription, error) {
	return s.nc.Subscribe(bnats.PatchListQueryWildcard(), func(msg *gonats.Msg) {
		agentID := strings.TrimPrefix(msg.Subject, "beacon.patchlist.")
		if agentID == "" || agentID == msg.Subject {
			return
		}
		if !s.agentReplyAllowed(ctx, msg, replyAgent, agentID) {
			return
		}

		s.respondPatchList(ctx, msg, agentID, s.patchListReply(ctx, agentID))
	})
}

// patchListReply is the sources an agent is to use. An agent nobody knows has
// no list; a database that cannot say is an error the agent has to hear of,
// or it would go on with its own sources, which the list is there to replace.
func (s *Server) patchListReply(ctx context.Context, agentID string) proto.PatchListReply {
	platform, site, err := s.store.GetAgentPlatformSite(ctx, agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		s.logger.Warn("patch list query from an unknown agent", "agent_id", agentID)
		return proto.PatchListReply{}
	}
	var pl *store.PatchList
	if err == nil {
		pl, err = s.store.ResolvePatchListForAgent(ctx, agentID, platform, site)
	}
	if err != nil {
		s.logger.Warn("resolve patch list failed", "agent_id", agentID, "error", err)
		return proto.PatchListReply{Error: "the server could not read which patch list applies to this endpoint"}
	}
	if pl == nil {
		return proto.PatchListReply{}
	}
	return proto.PatchListReply{OSFamily: pl.OSFamily, Repos: splitRepoLines(pl.Repos)}
}

func (s *Server) respondPatchList(ctx context.Context, msg *gonats.Msg, agentID string, reply proto.PatchListReply) {
	payload, err := json.Marshal(reply)
	if err != nil {
		return
	}
	s.respondToAgent(ctx, msg, replyAgent, agentID, payload)
}

// splitRepoLines turns the newline-separated repos field into a clean
// slice — blank lines and stray whitespace dropped, since these are
// hand-edited in a textarea.
func splitRepoLines(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		out = append(out, l)
	}
	return out
}
