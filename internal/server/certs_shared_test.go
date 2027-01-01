package server

import (
	"sync"
	"testing"
)

func TestCertificatesReadAtOnceAreOne(t *testing.T) {
	for range 200 {
		s := &sharedRows{}
		got := make([]*reportedCert, 8)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() { got[i] = s.addCert([]byte("same"), &reportedCert{}) })
		}
		wg.Wait()
		for _, c := range got {
			if c != got[0] || c != s.cert([]byte("same")) {
				t.Fatal("two copies of one certificate")
			}
		}
	}
}
