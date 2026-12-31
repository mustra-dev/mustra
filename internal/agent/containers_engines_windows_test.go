package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// oneAnswerPipe serves one HTTP answer per connection on a named pipe.
func oneAnswerPipe(t *testing.T, body string) string {
	t.Helper()
	path := fmt.Sprintf(`\\.\pipe\mustra-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, 8, 65536, 65536, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		h := first
		for {
			err := windows.ConnectNamedPipe(h, nil)
			if err == windows.ERROR_NO_DATA {
				// Opened and closed again before we got here, as pipeEngine
				// does to read the owner. The next client needs it free.
				if windows.DisconnectNamedPipe(h) != nil {
					return
				}
				continue
			}
			if err != nil && err != windows.ERROR_PIPE_CONNECTED {
				return
			}
			serving := h
			if h, err = windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, 8, 65536, 65536, 0, nil); err != nil {
				return
			}
			go func() {
				buf := make([]byte, 4096)
				var n uint32
				if windows.ReadFile(serving, buf, &n, nil) == nil && n > 0 {
					answer := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					_ = windows.WriteFile(serving, []byte(answer), &n, nil)
					_ = windows.FlushFileBuffers(serving)
				}
				_ = windows.CloseHandle(serving)
			}()
		}
	}()
	return path
}

func TestDockerPipeIsReadAndLabelled(t *testing.T) {
	path := oneAnswerPipe(t, `[{"Id":"1","Names":["/web"],"Image":"nginx","State":"running"}]`)
	engines := pipeEngine(path, slog.New(slog.DiscardHandler))
	if len(engines) != 1 {
		t.Fatalf("found %d engines", len(engines))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := newEngineClient(engines[0])
	got, err := client.list(ctx, 10)
	if err != nil || len(got) != 1 || containerName(got[0]) != "web" {
		t.Fatalf("got %+v, %v", got, err)
	}
	// The pipe belongs to whoever runs the test, or to Administrators when
	// that is an elevated administrator or SYSTEM.
	if !windows.GetCurrentProcessToken().IsElevated() && engines[0].user == "" {
		t.Error("an ordinary user's pipe passed for the host's engine")
	}
}

func TestNoDockerPipeIsNoEngine(t *testing.T) {
	if got := pipeEngine(`\\.\pipe\mustra-test-absent`, slog.New(slog.DiscardHandler)); got != nil {
		t.Errorf("got %+v", got)
	}

}
