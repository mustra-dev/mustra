package server

import (
	"testing"
)

// "is 100%; alert when share < 100%" explained nothing.
func TestAlertTextIsNotRoundedOntoItsThreshold(t *testing.T) {
	for _, c := range []struct {
		v, threshold float64
		want         string
	}{
		{99.9667, 100, "99.97"}, {99.6, 100, "99.6"}, {100, 100, "100"}, {33.3333, 50, "33.3"},
		{0.04, 0, "0.04"}, {1204, 1000, "1204"}, {99.5, 99.5, "99.5"}, {99.99999999, 100, "99.99999999"},
	} {
		if got := measuredNumber(c.v, c.threshold); got != c.want {
			t.Errorf("%v against %v reads %s, want %s", c.v, c.threshold, got, c.want)
		}
	}
	if got := describeThreshold(panelThreshold{Op: "lt", Value: 99.5, Label: "pass", Percent: true}); got != `"pass" share < 99.5%` {
		t.Error(got)
	}
}
