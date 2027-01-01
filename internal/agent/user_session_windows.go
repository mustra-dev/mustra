//go:build windows

package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// signedInSession is the session pickUserSession chooses, with the token of
// whoever is signed in there, which the caller closes.
func signedInSession(wanted string) (userSession, windows.Token, error) {
	console := windows.WTSGetActiveConsoleSessionId()
	ids := []uint32{}
	if console != 0xffffffff {
		ids = append(ids, console)
	}
	ids = append(ids, remoteSessions(console)...)

	tokens := map[uint32]windows.Token{}
	var sessions []userSession
	var consoleErr error
	for _, id := range ids {
		s, token, err := sessionUser(id)
		if err != nil {
			if id == console {
				consoleErr = err
			}
			continue
		}
		s.Console = id == console
		tokens[id] = token
		sessions = append(sessions, s)
	}
	picked, err := pickUserSession(sessions, wanted)
	for id, token := range tokens {
		if err != nil || id != picked.ID {
			token.Close()
		}
	}
	if err != nil {
		// With nobody at all, what Windows said about the console says more:
		// a missing privilege looks the same as an empty desktop.
		if len(sessions) == 0 && consoleErr != nil {
			err = consoleErr
		}
		return userSession{}, 0, err
	}
	return picked, tokens[picked.ID], nil
}

// remoteSessions are the other sessions somebody is connected to now. One
// that was disconnected still has a user, and nobody looking at it.
func remoteSessions(console uint32) []uint32 {
	var first *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &first, &n) != nil {
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(first)))
	var out []uint32
	for _, s := range unsafe.Slice(first, n) {
		if s.State == windows.WTSActive && s.SessionID != 0 && s.SessionID != console {
			out = append(out, s.SessionID)
		}
	}
	return out
}

func sessionUser(id uint32) (userSession, windows.Token, error) {
	var token windows.Token
	if r, _, err := procWTSQueryUserToken.Call(uintptr(id), uintptr(unsafe.Pointer(&token))); r == 0 {
		return userSession{}, 0, err
	}
	u, err := token.GetTokenUser()
	if err != nil {
		token.Close()
		return userSession{}, 0, err
	}
	name, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		token.Close()
		return userSession{}, 0, err
	}
	return userSession{ID: id, Name: name, Domain: domain}, token, nil
}
