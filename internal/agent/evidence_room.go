package agent

import (
	"fmt"
	"io"
	"path/filepath"
)

// Evidence is staged on the disk the agent, and often the whole system, runs
// from. An endpoint under investigation must not be stopped by a full disk, so
// a collection leaves as much room as a Reveal quarantine does.

// evidenceRoomEvery is how much is written between two looks at the disk.
const evidenceRoomEvery = 16 << 20

// evidenceRoom refuses to stage need more bytes beside dst when that would
// fill the disk. An unknown amount of space is no reason to refuse.
func evidenceRoom(dst string, need int64) error {
	free, err := revealDiskFree(filepath.Dir(dst))
	if err != nil || free >= uint64(max(need, 0))+revealDiskSpare {
		return nil
	}
	return fmt.Errorf("there is not enough room to collect the evidence on the disk of the agent's data: %d MB are free, and %d MB of them have to stay free. Nothing was kept",
		free>>20, revealDiskSpare>>20)
}

// evidenceWriter stops a collection whose size is not known beforehand once
// the disk is nearly full.
type evidenceWriter struct {
	to   io.Writer
	dst  string
	left int64 // until the next look
}

func (w *evidenceWriter) Write(p []byte) (int, error) {
	if w.left -= int64(len(p)); w.left < 0 {
		if err := evidenceRoom(w.dst, int64(len(p))); err != nil {
			return 0, err
		}
		w.left = evidenceRoomEvery
	}
	return w.to.Write(p)
}
