package agent

import "testing"

func TestPickUserSession(t *testing.T) {
	console := userSession{ID: 1, Name: "ana", Domain: "PC", Console: true}
	bob := userSession{ID: 2, Name: "bob", Domain: "CORP"}
	bobAgain := userSession{ID: 5, Name: "Bob", Domain: "corp"}
	otherBob := userSession{ID: 6, Name: "bob", Domain: "PC"}
	carol := userSession{ID: 3, Name: "carol", Domain: "CORP"}
	temp := userSession{ID: 4, Name: "mustra-abcdef12", Domain: "PC"}
	if !validJITName(temp.Name) {
		t.Fatalf("%s is not a temporary account's name", temp.Name)
	}
	for _, c := range []struct {
		name     string
		sessions []userSession
		wanted   string
		id       uint32 // 0: refused
	}{
		{"nobody", nil, "", 0},
		{"the console comes first", []userSession{bob, console}, "", 1},
		{"only over Remote Desktop", []userSession{bob}, "", 2},
		{"the same person twice", []userSession{bob, bobAgain}, "", 2},
		{"two people", []userSession{bob, carol}, "", 0},
		{"beside an administrator's temporary account", []userSession{temp, bob}, "", 2},
		{"a temporary account alone", []userSession{temp}, "", 0},
		{"named", []userSession{console, bob, carol}, "carol", 3},
		{"named with the domain", []userSession{otherBob, bob}, `corp\bob`, 2},
		{"a name two people have", []userSession{otherBob, bob}, "bob", 0},
		{"not signed in", []userSession{console}, "dave", 0},
	} {
		got, err := pickUserSession(c.sessions, c.wanted)
		if got.ID != c.id || (err == nil) != (c.id != 0) {
			t.Errorf("%s: session %d, %v", c.name, got.ID, err)
		}
	}
}
