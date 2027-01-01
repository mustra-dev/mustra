package deploy

import "testing"

// A file version, an application's version and a registry number all reach
// Compare as text. "At least 9" holds for 10 as well.
func TestCompareOrdersNumbersInText(t *testing.T) {
	for _, c := range []struct {
		actual, op, want string
		holds            bool
	}{
		{"10.0.1", "gte", "9.0", true},
		{"10.0.1", "lt", "9.0", false},
		{"9.5", "gt", "10", false},
		{"100", "gte", "20", true},
		{"7", "lte", "20", true},
		{"1.2.0", "gte", "1.2", true},
		{"v10.1", "gt", "v9.9", true},
		// Dates and words keep the order they had.
		{"2026-02-01T00:00:00Z", "gt", "2026-01-31T00:00:00Z", true},
		{"beta", "gt", "alpha", true},
		// Equal means the same text, as before.
		{"1.2.0", "eq", "1.2", false},
		{"1.2.0", "ne", "1.2", true},
	} {
		got, err := Compare(c.actual, c.op, c.want)
		if err != nil || got != c.holds {
			t.Errorf("%q %s %q is %t (%v), want %t", c.actual, c.op, c.want, got, err, c.holds)
		}
	}
}
