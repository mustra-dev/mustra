package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A window whose groups were deleted restricts nobody, which the list has to
// say: the window still looks as if it protected something.
func TestMaintenanceWindowListShowsDeletedGroups(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	kept := staticGroup(t, f.st, "kept", f.ids[0])
	window := func(groups ...string) string {
		id := idgen.New("mw-")
		if err := f.st.UpsertMaintenanceWindow(ctx, store.MaintenanceWindow{ID: id, Name: id, Enabled: true, GroupIDs: append([]string{}, groups...),
			Weekdays: []int{1}, StartTime: "03:00", DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{"patch"}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteMaintenanceWindow(ctx, id) })
		return id
	}
	want := map[string][2]int{ // members, deleted groups
		window():                         {-1, 0},
		window(kept):                     {1, 0},
		window(kept, "cgrp-gone"):        {1, 1},
		window("cgrp-gone", "cgrp-gon2"): {0, 2},
	}
	var got struct {
		Windows []struct {
			ID            string `json:"id"`
			Members       int    `json:"members"`
			DeletedGroups int    `json:"deleted_groups"`
		} `json:"windows"`
	}
	if err := json.Unmarshal([]byte(f.save("GET /api/maintenance-windows", "", "")), &got); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, w := range got.Windows {
		if c, ok := want[w.ID]; ok {
			seen++
			if w.Members != c[0] || w.DeletedGroups != c[1] {
				t.Errorf("%d members, %d deleted groups; want %v", w.Members, w.DeletedGroups, c)
			}
		}
	}
	if seen != len(want) {
		t.Fatalf("listed %d of %d", seen, len(want))
	}
}
