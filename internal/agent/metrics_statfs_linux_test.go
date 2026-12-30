package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A statfs on an NFS mount whose server is gone does not return, and holds a
// thread. Metrics are read every few seconds, and Go ends a program that needs
// more than 10,000 threads.
func TestAMountThatHangsIsAskedOnce(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	old := statfs
	statfs = func(path string, st *unix.Statfs_t) error {
		calls.Add(1)
		if path == "/hung" {
			<-release
		}
		st.Blocks = 7
		return nil
	}
	t.Cleanup(func() { statfs = old })
	ask := func(path string) bool {
		_, ok := statfsTimeout(context.Background(), path, 50*time.Millisecond)
		return ok
	}
	for range 5 {
		if ask("/hung") {
			t.Fatal("a mount that hangs answered")
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d calls are waiting on the same mount, want 1", n)
	}
	if !ask("/") {
		t.Error("another mount was not read")
	}
	// The server is back.
	close(release)
	for end := time.Now().Add(5 * time.Second); !ask("/hung"); {
		if time.Now().After(end) {
			t.Fatal("the mount is not read again after it answers")
		}
	}
}
