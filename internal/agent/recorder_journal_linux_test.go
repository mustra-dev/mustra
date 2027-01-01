package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// journalctl writes a message with a control character as a list of bytes.
func TestASudoCommandWithControlCharactersIsRecorded(t *testing.T) {
	bin := t.TempDir()
	msg := "  mallory : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c \x1b[0mid"
	var bytes []string
	for _, b := range []byte(msg) {
		bytes = append(bytes, strconv.Itoa(int(b)))
	}
	script := "#!/bin/sh\ncat <<'X'\n" +
		`{"__CURSOR":"a","_COMM":"sudo","MESSAGE":[` + strings.Join(bytes, ",") + "]}\n" +
		`{"__CURSOR":"b","_COMM":"sudo","MESSAGE":"  alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"}` + "\nX\n"
	if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	got := make(chan proto.RecorderEvent, 10)
	r := &recorder{events: got}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.journalLogons(ctx)
	for _, want := range []string{"mallory", "alice"} {
		select {
		case ev := <-got:
			if ev.User != want {
				t.Errorf("recorded %+v, want a command by %s", ev, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no record of the command by %s", want)
		}
	}
}
