package proto

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Application probes: whether an app answers, asked by the endpoint itself
// before and after a patch job. A service can stay active while the app
// behind it is broken.

const (
	// MaxPatchProbes is how many probes one endpoint runs for a job.
	MaxPatchProbes = 10

	PatchProbeHTTP = "http"
	PatchProbeTCP  = "tcp"

	// What a probe came to.
	PatchProbePassed    = "passed"
	PatchProbeRegressed = "regressed" // passed before the job and fails now
	PatchProbeFailing   = "failing"   // failed before the job too
	PatchProbeUnchecked = "unchecked"
)

// PatchProbe is one check of an application, sent with "apply_patches".
type PatchProbe struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Kind is http (a GET of Target, an http or https URL) or tcp (a
	// connection to Target, host:port).
	Kind   string `json:"kind"`
	Target string `json:"target"`
	// ExpectStatus is the HTTP status that passes; 0 is any 2xx.
	ExpectStatus int `json:"expect_status,omitempty"`
	// ExpectText has to appear in the first 1 MiB of the HTTP response.
	ExpectText string `json:"expect_text,omitempty"`
	// AllowRemote lets the probe connect to another machine. Without it
	// only the endpoint's own addresses are reached.
	AllowRemote bool `json:"allow_remote,omitempty"`
}

// PatchProbeResult is what one probe came to. An agent that does not know
// probes sends none, which is "not checked", never a pass.
type PatchProbeResult struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"` // passed | regressed | failing | unchecked
	// Detail is why it does not pass. It never holds the response's text.
	Detail string `json:"detail,omitempty"`
}

// Check validates a probe. Both sides do: the server when it is saved, the
// agent before it connects anywhere.
func (p PatchProbe) Check() error {
	switch p.Kind {
	case PatchProbeHTTP:
		u, err := url.Parse(p.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("an HTTP probe needs a full http:// or https:// address")
		}
		if u.User != nil {
			return fmt.Errorf("a probe's address cannot hold a user name or password")
		}
		if u.Fragment != "" {
			return fmt.Errorf("a probe's address cannot have a # part")
		}
		if u.Port() != "" && !validPort(u.Port()) {
			return fmt.Errorf("port %s is not 1 to 65535", u.Port())
		}
		if p.ExpectStatus != 0 && (p.ExpectStatus < 200 || p.ExpectStatus > 599) {
			return fmt.Errorf("the expected status is 200 to 599")
		}
	case PatchProbeTCP:
		host, port, err := net.SplitHostPort(p.Target)
		if err != nil || host == "" || !validPort(port) || strings.ContainsAny(host, "/@ ") {
			return fmt.Errorf("a TCP probe needs host:port, like localhost:5432")
		}
		if p.ExpectStatus != 0 || p.ExpectText != "" {
			return fmt.Errorf("a TCP probe has no status or text to expect")
		}
	default:
		return fmt.Errorf("a probe's kind is http or tcp")
	}
	return nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}
