//go:build !windows

package agent

import (
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func collectFeatureHolds() []proto.FeatureHold { return nil }

func windowsDisplayVersion() string { return "" }

func setupDiagnosis(time.Time) string { return "" }
