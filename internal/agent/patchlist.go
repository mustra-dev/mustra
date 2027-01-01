package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// patchListAnswers holds the server's last answer, by agent ID.
var patchListAnswers sync.Map

// fetchPatchListOverride asks the server whether this agent has a Scan
// Management patch list assigned to it, and keeps the answer for when the
// server cannot give one. Without any, listing the updates goes on with the
// host's own sources when the server does not answer, so that a server away
// for a moment never breaks the patches sensor. An install does not: it would
// take updates from sources the list may be there to keep out.
func fetchPatchListOverride(ctx context.Context, nc *gonats.Conn, agentID string, install bool) (proto.PatchListReply, error) {
	if noRemoteCodeActive.Load() || nc == nil || agentID == "" {
		return proto.PatchListReply{}, nil
	}
	reply, err := askPatchList(ctx, nc, agentID)
	if err == nil && reply.Error == "" {
		patchListAnswers.Store(agentID, reply)
		return reply, nil
	}
	if last, ok := patchListAnswers.Load(agentID); ok {
		return last.(proto.PatchListReply), nil
	}
	switch {
	case err == nil:
		return proto.PatchListReply{}, errors.New("the patch sources are not known: " + reply.Error)
	case install:
		return proto.PatchListReply{}, fmt.Errorf("the patch sources are not known: the server did not say which patch list applies to this endpoint: %w", err)
	}
	return proto.PatchListReply{}, nil
}

func askPatchList(ctx context.Context, nc *gonats.Conn, agentID string) (reply proto.PatchListReply, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	payload, err := json.Marshal(proto.PatchListQuery{})
	if err != nil {
		return reply, err
	}
	msg, err := nc.RequestWithContext(ctx, bnats.PatchListQuery(agentID), payload)
	if err != nil {
		return reply, err
	}
	return reply, json.Unmarshal(msg.Data, &reply)
}
