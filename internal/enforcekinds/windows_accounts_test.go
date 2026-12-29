package enforcekinds

import (
	"strings"
	"testing"
)

func TestWindowsAccountsRefusals(t *testing.T) {
	n := func(v int) *int { return &v }
	for name, c := range map[string]WindowsAccountsConfig{
		"nothing":                 {},
		"too long":                {MinLength: n(15)},
		"minimum age over max":    {MinAgeDays: n(30), MaxAgeDays: n(30)},
		"lockout under reset":     {LockoutThreshold: n(5), LockoutMinutes: 5, LockoutResetMinutes: 10},
		"no reset time":           {LockoutThreshold: n(5), LockoutMinutes: 5},
		"unknown subcategory":     {Audit: map[string]string{"'; id": "both"}},
		"unknown audit direction": {Audit: map[string]string{"logon": "always"}},
	} {
		if s, err := Compile(KindWindowsAccounts, mustJSON(t, c)); err == nil {
			t.Errorf("%s was accepted: %v", name, s)
		}
	}
	// Passwords that never expire take any minimum age.
	if _, err := Compile(KindWindowsAccounts, mustJSON(t, WindowsAccountsConfig{MinAgeDays: n(1), MaxAgeDays: n(0)})); err != nil {
		t.Error(err)
	}
}

func TestWindowsAccountsLockedUntilUnlocked(t *testing.T) {
	n := 5
	s, err := Compile(KindWindowsAccounts, mustJSON(t, WindowsAccountsConfig{LockoutThreshold: &n, LockoutResetMinutes: 30}))
	if err != nil || len(s) != 1 {
		t.Fatalf("%v %v", s, err)
	}
	if fix := s[0].RemediateWindows; !strings.Contains(fix, "'LockoutDuration = -1'") || !strings.Contains(fix, "'LockoutBadCount = 5'") {
		t.Errorf("fix %s", fix)
	}
	if last := s[0].Rules[len(s[0].Rules)-1]; !strings.HasSuffix(last, "compare >= 99999") {
		t.Errorf("rule %s", last)
	}
}
