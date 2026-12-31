package agent

import (
	"context"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Showing a message to the person at the endpoint.
//
// There are two delivery channels here and they are not redundant:
//
//   - The Self Service window is the RELIABLE one. It is already a local web
//     UI the agent serves, so it works identically on every platform, needs
//     no session trickery, and the message survives until it is answered.
//   - A native toast is BEST EFFORT. It is what actually gets someone's
//     attention, but a service cannot reliably draw in a user's session --
//     that is what session 0 isolation on Windows exists to prevent -- so
//     every platform's route is a compromise and any of them can fail.
//
// So the toast is fired and forgotten, and the window is where the message
// really lives. A toast that fails to appear must never lose the message.

// activeNotification is the message currently awaiting an answer. One at a
// time, deliberately: a stack of competing restart prompts is not something
// a person can act on, and the newest is the one that matters.
type activeNotification struct {
	mu           sync.RWMutex
	msg          *proto.EndUserNotification
	shownAt      time.Time
	postponeUnti time.Time
}

func (a *activeNotification) set(m *proto.EndUserNotification) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.msg = m
	a.shownAt = time.Now()
	a.postponeUnti = time.Time{}
}

func (a *activeNotification) get() (*proto.EndUserNotification, time.Time) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.msg, a.postponeUnti
}

// takeExpired removes and returns the message once its deadline has passed.
func (a *activeNotification) takeExpired(now time.Time) *proto.EndUserNotification {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := a.msg
	if m == nil || m.Deadline == nil || !now.After(*m.Deadline) {
		return nil
	}
	a.msg = nil
	return m
}

// takeDue returns the message once, when a postponement of it has ended.
func (a *activeNotification) takeDue(now time.Time) *proto.EndUserNotification {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.msg == nil || a.postponeUnti.IsZero() || now.Before(a.postponeUnti) {
		return nil
	}
	a.postponeUnti = time.Time{}
	return a.msg
}

func (a *activeNotification) clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.msg = nil
}

func (a *activeNotification) postpone(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// By the clock on the wall: the other one stands still while a laptop sleeps.
	a.postponeUnti = time.Now().Round(0).Add(d)
}

// visible reports whether the message should be shown right now: it exists,
// its deadline has not passed, and it is not inside a postponement the
// person asked for.
func (a *activeNotification) visible() *proto.EndUserNotification {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.msg == nil {
		return nil
	}
	if a.msg.Deadline != nil && time.Now().After(*a.msg.Deadline) {
		return nil
	}
	if !a.postponeUnti.IsZero() && time.Now().Before(a.postponeUnti) {
		return nil
	}
	return a.msg
}

// showNotification records the message and makes a best-effort attempt at a
// native toast. It returns immediately: the endpoint acknowledging that it
// has the message is a different thing from the person answering it, and
// conflating them would hold the command channel open for however long
// somebody takes to look at their screen.
func (a *Agent) showNotification(ctx context.Context, m *proto.EndUserNotification) {
	old, _ := a.notification.get()
	a.notification.set(m)
	a.savePrompts()
	if old != nil && old.ActionID != m.ActionID {
		a.reportUnanswered(ctx, "end_user_notification", old.RunID, old.ActionID, "not answered: a newer message took its place")
	}
	go a.nativeToast(context.WithoutCancel(ctx), m)
	a.logger.Info("end-user notification shown", "kind", m.Kind, "title", m.Title, "run_id", m.RunID)
}

// nativeToast is the attention-getter. Every platform's route is a
// compromise, and failure is logged at debug rather than error: the Self
// Service window still has the message, so a missing toast is a degraded
// experience, not a lost one.
func (a *Agent) nativeToast(ctx context.Context, m *proto.EndUserNotification) {
	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	text := m.Title
	if m.Body != "" {
		text += "\n\n" + m.Body
	}

	// When the tray helper is running, it is showing this message as a
	// proper toast -- the product's icon, the operator's own buttons -- and
	// msg.exe would put a second, uglier copy of the same thing on screen.
	// One notification per notification.
	//
	// The window is a few poll intervals rather than one, so an endpoint
	// under load does not flicker back to the fallback; and because it
	// expires, killing the tray restores msg.exe on its own within half a
	// minute.
	if a.tray.active(30 * time.Second) {
		a.logger.Debug("tray helper is present, leaving the toast to it",
			"kind", m.Kind, "run_id", m.RunID)
		return
	}

	user := ""
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" { // those find the desktop themselves
		user = interactiveUser()
	}
	argv := toastCommand(runtime.GOOS, user, m.Title, m.Body, text)
	cmd := exec.CommandContext(tctx, argv[0], argv[1:]...)
	if err := cmd.Run(); err != nil {
		a.logger.Debug("native toast unavailable, the Self Service window still has the message",
			"os", runtime.GOOS, "error", err)
	}
}

// toastCommand is the command that draws a notification. The shell gets the
// text as arguments, never inside its script: this runs as root, the text can
// carry the name of a file any local user chose, and quoting for Go leaves
// $(...) and backticks live in a shell. user is who sits at a Linux desktop,
// empty when that is not known.
func toastCommand(goos, user, title, body, text string) []string {
	switch goos {
	case "windows":
		// msg.exe is the one route that works from a service across session
		// 0 isolation without a helper process living in the user's session.
		// It is plain and old, which is exactly why it still works -- and it
		// is the fallback for an endpoint with no tray helper running.
		return []string{"msg.exe", "*", "/TIME:120", text}
	case "darwin":
		// osascript has to run AS the console user; run as root it draws
		// into a session nobody is looking at.
		return []string{"/bin/sh", "-c",
			`launchctl asuser "$(stat -f %u /dev/console)" /usr/bin/osascript -e "$1"`, "mustra-toast",
			"display notification " + appleScriptString(body) + " with title " + appleScriptString(title)}
	default:
		// notify-send needs the logged-in user's bus. Best effort by
		// definition: a headless Linux host has nobody to notify anyway.
		return []string{"/bin/sh", "-c",
			`u=$3; [ -n "$u" ] || u=$(who 2>/dev/null | awk 'NR==1{print $1}'); [ -n "$u" ] && ` +
				`uid=$(id -u "$u") && DISPLAY=:0 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus ` +
				`sudo -u "$u" notify-send -- "$1" "$2"`, "mustra-toast", title, body, user}
	}
}

// appleScriptString quotes a Go string as an AppleScript literal, in which a
// backslash and a double quote are the only special characters.
func appleScriptString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// notificationAnswer is what the window or the tray sends. ID is the message
// that was on screen; one from before 1.30.0 leaves it out.
type notificationAnswer struct {
	ID              string `json:"id"`
	Action          string `json:"action"`
	PostponeMinutes int    `json:"postpone_minutes"`
}

// answerNotification records what the person chose and tells the server.
// The answer is the point of the whole feature: a restart prompt nobody can
// prove was postponed twice is indistinguishable from one never shown.
func (a *Agent) answerNotification(ctx context.Context, ans notificationAnswer) string {
	msg, _ := a.notification.get()
	if msg == nil {
		return "there is no notification to answer"
	}
	// A newer message took the place of the one that was answered. Nobody has
	// seen it yet, and it may be a restart prompt.
	if ans.ID != "" && ans.ID != msg.ID {
		return "A newer message has arrived in the meantime. Please read and answer that one."
	}
	action, postponeMinutes := ans.Action, ans.PostponeMinutes

	detail := ""
	switch action {
	case "postponed":
		if !msg.AllowPostpone {
			return "this notification cannot be postponed"
		}
		if postponeMinutes <= 0 {
			postponeMinutes = 60
		}
		a.notification.postpone(time.Duration(postponeMinutes) * time.Minute)
		a.savePrompts()
		detail = "postponed for " + strconv.Itoa(postponeMinutes) + " minute(s)"
	case "acknowledged":
		a.notification.clear()
		a.savePrompts()
		detail = "acknowledged"
	case "restart_now":
		a.notification.clear()
		a.savePrompts()
		detail = "restart accepted by the user"
		go a.restartNow(context.WithoutCancel(ctx))
	case actionOpenSoftwareUpdate:
		a.notification.clear()
		a.savePrompts()
		detail = "opened Software Update to install the macOS update"
		go openSoftwareUpdate(context.WithoutCancel(ctx), a.logger)
	default:
		return "unknown response: " + action
	}

	a.reportActionResult(ctx, proto.AgentActionResult{
		RunID: msg.RunID, ActionID: msg.ActionID, Kind: "end_user_notification",
		OK: true, Detail: detail,
	})
	a.logger.Info("end-user notification answered", "action", action, "detail", detail)
	return ""
}

// restartNow reboots after a short grace period, so the answer reaches the
// server before the machine goes away. Reported first, restarted second --
// the other order loses the record of what the person chose.
func (a *Agent) restartNow(ctx context.Context) {
	time.Sleep(10 * time.Second)
	const msg = "Restart requested from mustra Self Service"
	var err error
	if runtime.GOOS == "windows" {
		err = exec.Command("shutdown.exe", "/r", "/t", "30", "/f", "/c", msg).Run()
	} else {
		err = scheduleRestart(ctx, 1, msg)
	}
	if err != nil {
		a.logger.Error("user-accepted restart failed", "error", err)
	}
}

// notificationForWindow is what the Self Service window renders. Returns nil
// when there is nothing to show, including while a postponement the person
// asked for is still running.
func (a *Agent) notificationForWindow() map[string]any {
	m := a.notification.visible()
	if m == nil {
		return nil
	}
	out := map[string]any{
		"id": m.ID, "kind": m.Kind, "title": m.Title, "body": m.Body,
		"allow_postpone": m.AllowPostpone, "postpone_minutes": m.PostponeMinutes,
	}
	// Only when the operator defined some. Absent means the window renders
	// the defaults for the kind, which is what every message sent by a
	// server too old to set this field looks like.
	if len(m.Buttons) > 0 {
		out["buttons"] = m.Buttons
	}
	if m.Deadline != nil {
		out["deadline"] = m.Deadline.Format(time.RFC3339)
		out["minutes_left"] = int(time.Until(*m.Deadline).Minutes())
	}
	if m.Kind == proto.EUNKindRestart {
		out["countdown_minutes"] = m.CountdownMinutes
	}
	return out
}
