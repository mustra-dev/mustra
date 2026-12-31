package server

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A group is matched on the snapshots its rules name, wherever in the rules
// that is; the list of groups and one group's members agree.
func TestGroupsReadTheSensorsTheirRulesName(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	has, hasNot := ids[0], ids[1]
	for sensor, data := range map[string][2]string{
		"installed_apps": {`[{"name":"probe-app","version":"2"}]`, `[{"name":"probe-app","version":"1"}]`},
		"services":       {`[{"name":"probe","state":"running"}]`, `[{"name":"probe","state":"stopped"},{"name":"other","state":"running"}]`},
		"disks":          {`[{"mount":"/","used_pct":95}]`, `[{"mount":"/","used_pct":5},{"mount":"/x","used_pct":95}]`},
	} {
		for i, id := range []string{has, hasNot} {
			if err := st.UpsertSensorData(ctx, id, sensor, time.Now(), []byte(data[i])); err != nil {
				t.Fatal(err)
			}
		}
	}
	text := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	version := groups.Rule{Field: "installed_apps.version", Op: groups.OpEquals, Value: "2"}
	var all []string
	for i, rules := range [][]groups.Rule{
		{version},
		{{Field: groups.GroupField, Op: groups.OpGroup, Value: text(groups.RuleGroup{Rules: []groups.Rule{version}})}},
		{{Field: "services._row", Op: "same_row", Value: text([]groups.Rule{{Field: "services.name", Op: groups.OpEquals, Value: "probe"}, {Field: "services.state", Op: groups.OpEquals, Value: "running"}})}},
		{{Field: "installed_apps.name", Op: groups.OpEquals, Value: "probe-app"}, {Field: "services.state", Op: groups.OpNotEquals, Value: "stopped"}},
	} {
		g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: fmt.Sprint("reads ", i, idgen.New("")), Kind: "dynamic", MatchMode: "all", Rules: rules, CreatedBy: "test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
		all = append(all, g.ID)
		members, err := s.resolveGroupMembers(ctx, *g)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(members, has) || slices.Contains(members, hasNot) {
			t.Errorf("rules %d: members %v", i, members)
		}
	}
	missing := idgen.New("cgrp-")
	fixed := staticGroup(t, st, "reads", hasNot)
	byGroup, err := s.membersByGroup(ctx, append(slices.Clone(all), fixed, missing))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range all {
		if !byGroup[id][has] || byGroup[id][hasNot] {
			t.Errorf("group %s resolved with the others: %v", id, byGroup[id])
		}
	}
	if !reflect.DeepEqual(byGroup[fixed], map[string]bool{hasNot: true}) {
		t.Errorf("the static group: %v", byGroup[fixed])
	}
	if _, ok := byGroup[missing]; ok {
		t.Error("a deleted group has members")
	}
	// Scoped to a group that is gone, a package is for nobody, not for all.
	if scoped, err := s.agentsInGroups(ctx, []string{missing}); err != nil || scoped == nil || len(scoped) != 0 {
		t.Errorf("a deleted group resolved to %v, %v", scoped, err)
	}
}
