//go:build !windows

package agent

import "github.com/mustra-dev/mustra/internal/proto"

// windowsNeighbors6 is empty here: ip neigh and ndp list IPv6 as text.
func windowsNeighbors6() []proto.NeighborInfo { return nil }
