package server

import (
	"context"
	"testing"
)

// An empty answer means "use your own sources", so a server that cannot read
// the patch list must not give one.
func TestPatchListReplySaysWhenItCannotTell(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	if got := s.patchListReply(ctx, f.ids[0]); got.Error != "" || len(got.Repos) != 0 {
		t.Errorf("no list assigned: %+v", got)
	}
	if got := s.patchListReply(ctx, "agt-nobody"); got.Error != "" {
		t.Errorf("unknown agent: %+v", got)
	}
	f.exec(`ALTER TABLE patch_lists RENAME TO patch_lists_away`)
	t.Cleanup(func() { f.exec(`ALTER TABLE patch_lists_away RENAME TO patch_lists`) })
	if got := s.patchListReply(ctx, f.ids[0]); got.Error == "" {
		t.Errorf("the list could not be read: %+v", got)
	}
}
