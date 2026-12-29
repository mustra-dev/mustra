package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// "Get help" in the Self Service window: the person writes what is wrong
// and it becomes an item in the operators' triage queue.
//
// Anybody who can open the window can send one, so the agent bounds how
// much and how often before anything reaches the outbox. It keeps the ID,
// the time and the state of each request, never its text: the next person
// at the computer may be somebody else.

const (
	helpPerHour = 5
	helpPerDay  = 10
	// helpKeep is how many requests the window lists.
	helpKeep    = 10
	maxHelpBody = 64 << 10
)

// helpSent is one request this endpoint sent.
type helpSent struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
	// Status is the queue's state for it, empty until the server has said
	// it has the request.
	Status string `json:"status,omitempty"`
}

// helpState is kept in the agent's store, so the form is there offline and
// a restart does not reset the limits.
type helpState struct {
	Enabled bool       `json:"enabled"`
	Sent    []helpSent `json:"sent,omitempty"` // oldest first
}

func (a *Agent) loadHelp() (helpState, error) {
	var st helpState
	raw, err := a.store.LoadHelp()
	if err != nil || raw == nil {
		return st, err
	}
	return st, json.Unmarshal(raw, &st)
}

func (a *Agent) saveHelp(st helpState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return a.store.SaveHelp(raw)
}

// updateHelp takes what a state reply says about help requests. A reply
// without it comes from a server that would drop one, so the form goes; no
// reply at all changes nothing.
func (a *Agent) updateHelp(reply proto.SelfServiceReply) {
	if reply.Help == nil && !reply.OK {
		return
	}
	a.helpMu.Lock()
	defer a.helpMu.Unlock()
	st, err := a.loadHelp()
	if err != nil {
		a.logger.Warn("read help requests", "error", err)
	}
	before, _ := json.Marshal(st)
	st.Enabled = reply.Help != nil && reply.Help.Enabled
	if reply.Help != nil {
		for _, r := range reply.Help.Requests {
			for i := range st.Sent {
				if st.Sent[i].ID == r.ID {
					st.Sent[i].Status = r.Status
				}
			}
		}
	}
	if after, _ := json.Marshal(st); string(after) == string(before) {
		return
	}
	if err := a.saveHelp(st); err != nil {
		a.logger.Warn("save help requests", "error", err)
	}
}

// helpForWindow is what the window shows: whether there is a form, whose
// name it sends, and the latest requests, newest first.
func (a *Agent) helpForWindow() map[string]any {
	a.helpMu.Lock()
	st, err := a.loadHelp()
	a.helpMu.Unlock()
	if err != nil || !st.Enabled {
		return nil
	}
	sent := []helpSent{}
	for i := len(st.Sent) - 1; i >= 0 && len(sent) < helpKeep; i-- {
		sent = append(sent, st.Sent[i])
	}
	return map[string]any{"user": helpUser(), "requests": sent, "max_subject": proto.MaxHelpSubject, "max_text": proto.MaxHelpText}
}

// helpUser is the account signed in at the computer, or nothing: the
// agent's own account says nothing about who is asking.
func helpUser() string { return proto.HelpRequest{User: interactiveUser()}.Clean().User }

// helpAllowed says why another request may not be sent now, or "".
func helpAllowed(sent []helpSent, now time.Time) string {
	hour, day := 0, 0
	for _, s := range sent {
		// Either side of now: a clock set back must not lift the limit, nor
		// one set forward hold it for good.
		ago := now.Sub(s.At).Abs()
		if ago < time.Hour {
			hour++
		}
		if ago < 24*time.Hour {
			day++
		}
	}
	if hour >= helpPerHour || day >= helpPerDay {
		return "This computer has sent several requests already. Wait a while, or contact your IT team another way."
	}
	return ""
}

// sendHelp queues one request and returns why it could not, in words for
// the person.
func (a *Agent) sendHelp(ctx context.Context, h proto.HelpRequest, publish func(context.Context, string, []byte) error) error {
	h = h.Clean()
	switch {
	case h.Subject == "" || h.Text == "":
		return errors.New("Say in a few words what is wrong, and describe it.")
	case !h.Fits():
		return errors.New("That is too long to send. Shorten it and try again.")
	case a.agentID == "":
		return errors.New("This computer is not connected to its server yet.")
	}
	a.helpMu.Lock()
	defer a.helpMu.Unlock()
	st, err := a.loadHelp()
	if err != nil {
		return errors.New("The request could not be saved on this computer.")
	}
	if !st.Enabled {
		return errors.New("Help requests are turned off for this computer.")
	}
	now := time.Now().UTC()
	if why := helpAllowed(st.Sent, now); why != "" {
		return errors.New(why)
	}
	req := helpSent{ID: "help-" + newSelfServiceToken()[:32], At: now}
	payload, err := json.Marshal(proto.AgentActionResult{AgentID: a.agentID, RunID: req.ID, ActionID: req.ID,
		Kind: proto.KindHelpRequest, OK: true, Timestamp: now, Help: &h})
	if err != nil {
		return errors.New("The request could not be saved on this computer.")
	}
	// Counted first: a limit that is written only after sending is no limit
	// on a disk that has become read-only.
	st.Sent = append(st.Sent, req)
	if n := len(st.Sent) - 2*helpKeep; n > 0 {
		st.Sent = st.Sent[n:]
	}
	if err := a.saveHelp(st); err != nil {
		return errors.New("The request could not be saved on this computer.")
	}
	if err := publish(ctx, bnats.AgentActionResult(a.agentID), payload); err != nil {
		a.logger.Warn("queue help request", "error", err)
		st.Sent = st.Sent[:len(st.Sent)-1]
		_ = a.saveHelp(st)
		return errors.New("The request could not be saved on this computer.")
	}
	return nil
}

func (a *Agent) handleSelfServiceHelp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Subject string `json:"subject"`
		Text    string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHelpBody)).Decode(&body); err != nil {
		writeLocalJSON(w, map[string]any{"ok": false, "error": "That is too long to send. Shorten it and try again."})
		return
	}
	err := a.sendHelp(context.WithoutCancel(r.Context()), proto.HelpRequest{Subject: body.Subject, Text: body.Text, User: helpUser()}, a.pub.Publish)
	if err != nil {
		writeLocalJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	message := "Sent to your IT team."
	if a.nc == nil || !a.nc.IsConnected() {
		message = "Saved. It is sent as soon as this computer reaches its server."
	}
	writeLocalJSON(w, map[string]any{"ok": true, "message": message, "help": a.helpForWindow()})
}
