package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The command runs as root and shows text that can hold the name of a file
// any local user chose. None of it may run.
func TestNotificationTextNeverReachesTheShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the commands are for /bin/sh")
	}
	dir := t.TempDir()
	stub := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, ran := filepath.Join(dir, "out"), filepath.Join(dir, "ran")
	stub("who", "echo root tty1")
	stub("sudo", `shift 2; exec "$@"`)
	stub("stat", "echo 501")
	stub("notify-send", `printf '%s\n' "$@" > "$OUT"`)
	stub("launchctl", `printf '%s\n' "$@" > "$OUT"`)

	title := "-u $(touch " + ran + ") `touch " + ran + "`"
	body := `/home/x/"; touch ` + ran + `; "$(touch ` + ran + `)` + "\n" + `back\slash 'ü'`
	for goos, want := range map[string]string{
		"linux":  "--\n" + title + "\n" + body + "\n",
		"darwin": "asuser\n501\n/usr/bin/osascript\n-e\ndisplay notification " + appleScriptString(body) + " with title " + appleScriptString(title) + "\n",
	} {
		argv := toastCommand(goos, "", title, body, "")
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "OUT="+out)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", goos, err, b)
		}
		got, err := os.ReadFile(out)
		if err != nil || string(got) != want {
			t.Errorf("%s was asked to show\n%s\nwant\n%s (%v)", goos, got, want, err)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatalf("%s: text of the notification ran as a command", goos)
		}
	}

	// Where the login records are gone, the user comes from systemd-logind.
	stub("who", "exit 0")
	stub("id", `echo "id $*" >> "$OUT.id"`)
	argv := toastCommand("linux", "alice", title, body, "")
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "OUT="+out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	if got, _ := os.ReadFile(out + ".id"); string(got) != "id -u alice\n" {
		t.Errorf("shown to %q", got)
	}
	if got := appleScriptString(`a"b\c`); got != `"a\"b\\c"` || strings.Contains(got, "\n") {
		t.Errorf("AppleScript literal %s", got)
	}
}
