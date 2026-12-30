package agent

import "testing"

// Homebrew refuses to run as root, so every brew of a command has to go
// through its owner, and nothing else of the command may.
func TestBrewAsOwner(t *testing.T) {
	const brew = "/opt/homebrew/bin/brew"
	const as = "sudo -u sam -H " + brew
	for _, c := range []struct{ in, want string }{
		{"brew install jq", as + " install jq"},
		{"brew update && brew upgrade jq", as + " update && " + as + " upgrade jq"},
		{"brew update; brew upgrade jq", as + " update; " + as + " upgrade jq"},
		{"brew list jq || brew install jq", as + " list jq || " + as + " install jq"},
		{"brew update\nbrew upgrade jq\n", as + " update\n" + as + " upgrade jq\n"},
		{"/opt/homebrew/bin/brew install jq", as + " install jq"},
		{"/usr/local/bin/brew install jq", "sudo -u sam -H /usr/local/bin/brew install jq"},
		{"cd /tmp && brew install jq", "cd /tmp && " + as + " install jq"},
		{"HOMEBREW_NO_AUTO_UPDATE=1 brew install jq", "sudo -u sam -H HOMEBREW_NO_AUTO_UPDATE=1 " + brew + " install jq"},
		{"arch -arm64 brew install jq", "sudo -u sam -H arch -arm64 " + brew + " install jq"},
		{"nice -n 10 brew install jq", "sudo -u sam -H nice -n 10 " + brew + " install jq"},
		{`HOMEBREW_CASK_OPTS="--appdir=/Applications --no-quarantine" brew install jq`,
			`sudo -u sam -H HOMEBREW_CASK_OPTS="--appdir=/Applications --no-quarantine" ` + brew + " install jq"},
		{"if ! brew list jq; then brew install jq; fi", "if ! " + as + " list jq; then " + as + " install jq; fi"},
		{"for p in jq yq; do brew install $p; done", "for p in jq yq; do " + as + " install $p; done"},
		{"brew install jq && rm -rf /Library/Old", as + " install jq && rm -rf /Library/Old"},
		{"if brew list jq; then brew upgrade jq; fi", "if " + as + " list jq; then " + as + " upgrade jq; fi"},
		{"v=$(brew --prefix)", "v=$(" + as + " --prefix)"},
		{"echo homebrew is here", "echo homebrew is here"},
		{"echo 'install brew first'", "echo 'install brew first'"},
		{"rm -f /tmp/brew /tmp/x", "rm -f /tmp/brew /tmp/x"},
		{"sudo -u kim -H /opt/homebrew/bin/brew install jq", "sudo -u kim -H /opt/homebrew/bin/brew install jq"},
	} {
		if got := brewAsOwner(c.in, "sam", brew); got != c.want {
			t.Errorf("%q\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}
