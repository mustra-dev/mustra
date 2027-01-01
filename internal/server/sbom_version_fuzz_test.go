package server

import "testing"

// Versions come from whatever is on an endpoint's disk. Sorting them needs an
// order that does not contradict itself.
func FuzzCompareComponentVersions(f *testing.F) {
	for _, v := range [][3]string{{"1.0", "1.0.0", "1.0-rc1"}, {"1.1.1w", "1.1.1", "1.1.1.1"}, {"5.3.0.RELEASE", "5.3", "v5.3.0+x"}, {"1.0.post1", "", "a.0.b"}} {
		f.Add(v[0], v[1], v[2])
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, bc, ac := compareComponentVersions(a, b), compareComponentVersions(b, c), compareComponentVersions(a, c)
		if compareComponentVersions(a, a) != 0 || compareComponentVersions(b, a) != -ab {
			t.Fatalf("%q and %q: %d one way, %d the other", a, b, ab, compareComponentVersions(b, a))
		}
		if ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("%q <= %q <= %q, but the first is after the last", a, b, c)
		}
	})
}
