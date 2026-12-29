package swinventory

import "strings"

// Matching one application across operating systems, where neither a
// package's detection nor the inventory name can: "Mozilla Firefox (x64
// en-US)" on Windows is "Firefox" on a Mac.

// crossOSAliases are names one application goes by on different systems.
var crossOSAliases = map[string]string{
	"zoom us": "zoom", "zoom workplace": "zoom",
	"vlc media player": "vlc", "docker desktop": "docker", "iterm2": "iterm",
}

// crossOSSuffixes are what a name adds only to say which system it is for.
var crossOSSuffixes = []string{" for mac os", " for macos", " for mac", " for windows", " for linux", " macos", " mac", " windows", " linux"}

func crossOSName(p Product) string {
	k := p.Key
	for _, s := range crossOSSuffixes {
		if t := strings.TrimSuffix(k, s); t != k && t != "" {
			k = t
			break
		}
	}
	if a, ok := crossOSAliases[k]; ok {
		return a
	}
	vendor, _, _ := strings.Cut(Key(p.Vendor), " ")
	if t := strings.TrimPrefix(k, vendor+" "); vendor != "" && t != "" {
		k = t
	}
	if a, ok := crossOSAliases[k]; ok {
		return a
	}
	return k
}

// SameAcrossOS reports whether two products, seen on different operating
// systems, are the same application: the same name once the vendor and the
// system are left out of it, from the same vendor. An unknown vendor is
// never the same, because a name alone ("Notes", "Terminal") is not enough
// to install something by.
func SameAcrossOS(a, b Product) bool {
	va, vb := Key(a.Vendor)+" ", Key(b.Vendor)+" "
	if va == " " || vb == " " || !strings.HasPrefix(va, vb) && !strings.HasPrefix(vb, va) {
		return false
	}
	return crossOSName(a) == crossOSName(b)
}
