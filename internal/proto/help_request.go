package proto

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// A help request typed into the Self Service window. It travels as an
// AgentActionResult of kind KindHelpRequest, whose ActionID is the
// request's own ID: that subject is already allowed for every agent and
// rides the durable outbox, so a request written offline arrives later, and
// one delivered twice files once.

const (
	KindHelpRequest = "help_request"

	// Limits, held by the agent and again by the server.
	MaxHelpSubject = 120
	MaxHelpText    = 4000
	MaxHelpUser    = 100
)

// HelpRequest is what the person wrote. Whoever can open the window can
// write anything here, so both sides clean it (Clean) and nothing in it is
// trusted: the endpoint comes from the connection, not from the text.
type HelpRequest struct {
	Subject string `json:"subject"`
	Text    string `json:"text"`
	// User is the account name signed in at the computer, and all that is
	// said about the person. Empty when nobody could be named.
	User string `json:"user,omitempty"`
}

// SelfServiceHelp tells the window whether to offer the form, and how the
// requests this endpoint sent are doing. A server that leaves it out does
// not know help requests.
type SelfServiceHelp struct {
	Enabled  bool                `json:"enabled"`
	Requests []HelpRequestStatus `json:"requests,omitempty"`
}

// HelpRequestStatus is a request the server has filed. Never what it said:
// the next person at the computer may be somebody else.
type HelpRequestStatus struct {
	ID     string `json:"id"`
	Status string `json:"status"` // new | in_progress | waiting | resolved
}

// Clean removes what has no place in the text: invalid UTF-8, control
// characters, and the direction overrides that make text read as something
// it is not. The subject is one line. It does not cut anything: Fits says
// whether the result is within the limits.
func (h HelpRequest) Clean() HelpRequest {
	line := func(s string) string { return strings.Join(strings.Fields(cleanText(s)), " ") }
	return HelpRequest{Subject: line(h.Subject), User: line(h.User),
		Text: strings.TrimSpace(cleanText(strings.ReplaceAll(h.Text, "\r\n", "\n")))}
}

// Fits says whether the request, once cleaned, is within the limits.
func (h HelpRequest) Fits() bool {
	return utf8.RuneCountInString(h.Subject) <= MaxHelpSubject && utf8.RuneCountInString(h.Text) <= MaxHelpText &&
		utf8.RuneCountInString(h.User) <= MaxHelpUser
}

func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r':
			return '\n'
		case r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
}
