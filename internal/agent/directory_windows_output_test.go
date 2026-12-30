package agent

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func directoryOutput(t *testing.T, fields map[string]any) proto.DirectoryInfo {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseDirectoryWindows(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// "Last, First" is a common way to name accounts, and Active Directory
// escapes the comma in the DN.
func TestDirectoryNamesWithCommas(t *testing.T) {
	d := directoryOutput(t, map[string]any{
		"joined": true, "kind": "workgroup", "domain": "corp.example",
		"computer_groups": []string{`CN=Workstations,OU=Groups,DC=corp,DC=example`},
		"users": []map[string]any{
			{"name": "ana", "source": "ad", "manager": `CN=Doe\, John,OU=Sales,DC=corp,DC=example`,
				"groups": []string{`CN=VPN\, external,OU=Groups,DC=corp,DC=example`, `CN=all staff,DC=corp,DC=example`}},
			{"name": "local", "source": "local", "groups": []string{"Users, all"}},
		},
	})
	u := d.Users[0]
	if u.Manager != "Doe, John" || !slices.Equal(u.Groups, []string{"all staff", "VPN, external"}) {
		t.Errorf("manager %q, groups %q", u.Manager, u.Groups)
	}
	if !slices.Equal(d.ComputerGroups, []string{"Workstations"}) || !slices.Equal(d.Users[1].Groups, []string{"Users, all"}) {
		t.Errorf("computer groups %q, local groups %q", d.ComputerGroups, d.Users[1].Groups)
	}
}

func TestNameOfDN(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "",
		`CN=Printer\+Scan \"2\",DC=x`:  `Printer+Scan "2"`,
		`CN=back\\slash,DC=x`:          `back\slash`,
		`CN=old\0ADEL:1f0c,CN=Deleted`: "old\nDEL:1f0c",
		`CN=J\C3\BCrgen,DC=x`:          "Jürgen",
		`CN=ends in a backslash\`:      `ends in a backslash\`,
		`OU=not a CN,DC=x`:             "OU=not a CN",
		`cn=#1 team,DC=x`:              "#1 team",
	} {
		if got := nameOfDN(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Format from Microsoft's "Troubleshoot devices by using the dsregcmd
// command", and from German nltest.
func TestDirectoryTenantAndController(t *testing.T) {
	joined := "             AzureAdJoined : YES\n          EnterpriseJoined : NO\n              DomainJoined : YES\n\n" +
		"                  DeviceId : 0b0b0b0b-1111-2222-3333-444444444444\n                Thumbprint : AA\n"
	registered := "             AzureAdJoined : NO\n          EnterpriseJoined : NO\n              DomainJoined : NO\n\n" +
		"           WorkplaceJoined : YES\n         WorkplaceDeviceId : 99999999-1111-2222-3333-444444444444\n       WorkplaceTenantName : Somebody Else\n"
	german := "           Domänencontroller: \\\\SRV1\n      Adresse: \\\\192.0.2.10\n     Dom-GUID: 1\n     Dom-Name: corp.example\n"
	for name, c := range map[string]struct {
		joined                       bool
		dsreg, nltest                string
		kind, tenant, device, domctl string
	}{
		"hybrid": {true, joined + "                TenantName : Hybrid Example\n                  TenantId : 55555555\n", "           DC: \\\\DC1.corp.example\n      Address: \\\\192.0.2.10\n",
			"hybrid", "Hybrid Example", "0b0b0b0b-1111-2222-3333-444444444444", "DC1.corp.example"},
		"a blank tenant name, German nltest": {true, joined + "                TenantName : \n                  TenantId : 55555555\n", german,
			"hybrid", "", "0b0b0b0b-1111-2222-3333-444444444444", "SRV1"},
		"only registered": {false, registered, "", "workgroup", "", "", ""},
		"no answers":      {true, "", "", "ad", "", "", ""},
	} {
		d := directoryOutput(t, map[string]any{"joined": c.joined, "kind": "workgroup", "users": []any{}, "dsregcmd": c.dsreg, "nltest": c.nltest})
		if d.Kind != c.kind || d.EntraTenant != c.tenant || d.EntraDeviceID != c.device || d.DC != c.domctl {
			t.Errorf("%s: kind %q tenant %q device %q dc %q", name, d.Kind, d.EntraTenant, d.EntraDeviceID, d.DC)
		}
	}
}

// lockoutTime stays set once the lockout is over.
func TestDirectoryAccountLocked(t *testing.T) {
	for _, c := range []struct {
		computed, since any
		want            bool
	}{
		{"0", "134058421950000000", false},
		{"16", "134058421950000000", true},
		{"8388608", "0", false}, // the password has expired
		{"8388624", "134058421950000000", true},
		{nil, "134058421950000000", true},
		{nil, "0", false},
		{nil, nil, false},
	} {
		d := directoryOutput(t, map[string]any{"joined": true, "users": []map[string]any{
			{"name": "ana", "source": "ad", "uac_computed": c.computed, "lockout_time": c.since}}})
		if d.Users[0].Locked != c.want {
			t.Errorf("computed %v, lockoutTime %v: locked %v", c.computed, c.since, d.Users[0].Locked)
		}
	}
}

func FuzzParseDirectoryWindows(f *testing.F) {
	f.Add(`{"joined":true,"users":[{"name":"a","source":"ad","manager":"CN=Doe\\, J,DC=x","groups":["CN=\\"]}],"dsregcmd":" TenantName : x","nltest":"DC: \\\\a"}`)
	f.Fuzz(func(t *testing.T, out string) { _, _ = parseDirectoryWindows([]byte(out)) })
}
