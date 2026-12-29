package agent

import "testing"

func TestMacManagedBy(t *testing.T) {
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	for p, want := range map[string]string{
		"/System/Library/Frameworks/x.jar": "os", "/usr/lib/ruby/gems/x.gemspec": "os", "/bin/x": "os", "/sbin/x": "os",
		"/Library/Apple/usr/x.jar":           "os",
		"/System/Volumes/Data/Users/a/x.jar": "", "/usr/local/lib/x.jar": "", "/usr/share/man/x.jar": "",
		"/Library/Developer/CommandLineTools/x.jar": "", "/Applications/A.app/x.jar": "", "/opt/homebrew/x.jar": "", "/Users/a/System/x": "",
		"/Systems/x": "",
	} {
		if got := macManagedBy(p, yes); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	if macManagedBy("/Library/Apple/usr/x.jar", no) != "" {
		t.Error("/Library/Apple counts without System Integrity Protection")
	}
	if sipProtected(t.TempDir()) || sipProtected("/nonexistent") {
		t.Error("an ordinary folder reads as protected")
	}
}
