package swinventory

import "testing"

func TestSameAcrossOS(t *testing.T) {
	type app struct{ name, vendor, os string }
	for _, c := range []struct {
		a, b app
		want bool
	}{
		{app{"Mozilla Firefox (x64 en-US)", "Mozilla", "windows"}, app{"Firefox", "", "darwin"}, true},
		{app{"Slack", "Slack Technologies Inc.", "windows"}, app{"Slack for Mac", "Slack", "darwin"}, true},
		{app{"Zoom Workplace (64-bit)", "Zoom Video Communications, Inc.", "windows"}, app{"zoom.us", "", "darwin"}, true},
		{app{"Microsoft Visual Studio Code (User)", "Microsoft Corporation", "windows"}, app{"Visual Studio Code", "", "darwin"}, true},
		{app{"VLC media player", "VideoLAN", "windows"}, app{"VLC", "", "darwin"}, true},
		{app{"Google Chrome", "Google LLC", "windows"}, app{"Google Chrome Beta", "Google", "darwin"}, false},
		{app{"Microsoft Teams", "Microsoft", "windows"}, app{"Microsoft Outlook", "Microsoft", "darwin"}, false},
		// The same name from another vendor, or from nobody known.
		{app{"Notes", "Contoso", "windows"}, app{"Notes", "Apple", "darwin"}, false},
		{app{"Payroll", "", "windows"}, app{"Payroll", "", "darwin"}, false},
		{app{"Payroll", "Contoso", "windows"}, app{"Payroll", "", "darwin"}, false},
		// A vendor is compared by whole words.
		{app{"Sync", "Box", "windows"}, app{"Sync", "Boxcryptor", "darwin"}, false},
	} {
		a, b := Normalize(c.a.name, c.a.vendor, c.a.os), Normalize(c.b.name, c.b.vendor, c.b.os)
		if got := SameAcrossOS(a, b); got != c.want || SameAcrossOS(b, a) != got {
			t.Errorf("%+v / %+v = %v, want %v", a, b, got, c.want)
		}
	}
}
