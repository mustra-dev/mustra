package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// selfServiceServer stands in for the control plane: it hands every Self
// Service request to answer and returns a connection to itself.
func selfServiceServer(t *testing.T, answer func(proto.SelfServiceRequest) proto.SelfServiceReply) *nats.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, "INFO {\"server_id\":\"t\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576}\r\n")
		in := bufio.NewReader(c)
		inbox := ""
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(line)
			switch {
			case len(f) == 0:
			case f[0] == "PING":
				fmt.Fprint(c, "PONG\r\n")
			case f[0] == "SUB":
				inbox = f[len(f)-1]
			case f[0] == "PUB":
				n, _ := strconv.Atoi(f[len(f)-1])
				body := make([]byte, n+2)
				if _, err := io.ReadFull(in, body); err != nil {
					return
				}
				var req proto.SelfServiceRequest
				_ = json.Unmarshal(body[:n], &req)
				reply, _ := json.Marshal(answer(req))
				fmt.Fprintf(c, "MSG %s %s %d\r\n%s\r\n", f[2], inbox, len(reply), reply)
			}
		}
	}()
	nc, err := nats.Connect("nats://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// Closing the window during an install must not stop the package manager
// half way, and what is recorded is who sat at the computer.
func TestSelfServiceInstallOutlivesItsWindow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the package command is a shell command")
	}
	was := signedInUser
	signedInUser = func() string { return "sam" }
	defer func() { signedInUser = was }()

	dir := t.TempDir()
	begun, done := filepath.Join(dir, "begun"), filepath.Join(dir, "done")
	seen := make(chan proto.SelfServiceRequest, 4)
	nc := selfServiceServer(t, func(req proto.SelfServiceRequest) proto.SelfServiceReply {
		seen <- req
		if req.Action == "install" {
			return proto.SelfServiceReply{OK: true, RunID: "run-1", Package: "touch " + begun + "; sleep 1; touch " + done}
		}
		return proto.SelfServiceReply{OK: true}
	})
	a := &Agent{nc: nc, agentID: "agt-1", store: openTestStore(t), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, closeWindow := context.WithCancel(context.Background())
	defer closeWindow()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(begun); err == nil {
				closeWindow()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	a.handleSelfServiceInstall(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/install", strings.NewReader(`{"item_id":"sw-1"}`)).WithContext(ctx))

	if _, err := os.Stat(done); err != nil {
		t.Error("the install was stopped when the window closed")
	}
	if req := <-seen; req.User != "sam" {
		t.Errorf("the install is recorded as asked for by %q", req.User)
	}
	if req := <-seen; req.Action != "install_result" || !req.OK {
		t.Errorf("reported result: %+v", req)
	}
}

// A package queued at the server for the maintenance window is not a failure.
func TestSelfServiceInstallWaitsForTheWindow(t *testing.T) {
	nc := selfServiceServer(t, func(proto.SelfServiceRequest) proto.SelfServiceReply {
		return proto.SelfServiceReply{OK: true, RunID: "run-1", Message: "7-Zip is queued", Error: "7-Zip is queued"}
	})
	a := &Agent{nc: nc, agentID: "agt-1", store: openTestStore(t), logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w := httptest.NewRecorder()
	a.handleSelfServiceInstall(w, httptest.NewRequest("POST", "/api/install", strings.NewReader(`{"item_id":"sw-1"}`)))
	var got struct {
		OK     bool   `json:"ok"`
		Output string `json:"output"`
		RunID  string `json:"run_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !got.OK || got.Output != "7-Zip is queued" || got.RunID != "run-1" {
		t.Errorf("the window is told %s (%v)", w.Body, err)
	}
}
