package agent

import (
	"errors"
	"fmt"
	"strings"
)

// userSession is somebody signed in to a Windows endpoint whose desktop is in
// use: at the console, or over Remote Desktop.
type userSession struct {
	ID           uint32
	Name, Domain string
	Console      bool
}

func (s userSession) full() string { return s.Domain + `\` + s.Name }

var errNobodySignedIn = errors.New("nobody is signed in")

// pickUserSession chooses whose session to work in. Without a name it is the
// console's, as it always was. A Remote Desktop session is only taken when it
// can be nobody else's: with several people signed in, guessing would show one
// person's message to another.
func pickUserSession(sessions []userSession, wanted string) (userSession, error) {
	if wanted != "" {
		var found []userSession
		for _, s := range sessions {
			if strings.EqualFold(wanted, s.Name) || strings.EqualFold(wanted, s.full()) {
				if s.Console {
					return s, nil
				}
				found = append(found, s)
			}
		}
		if len(found) == 0 {
			return userSession{}, fmt.Errorf("%s is not signed in", wanted)
		}
		return onlyUser(found)
	}
	var remote []userSession
	for _, s := range sessions {
		if s.Console {
			return s, nil
		}
		// An administrator's temporary account is not the person this
		// endpoint belongs to.
		if !validJITName(s.Name) {
			remote = append(remote, s)
		}
	}
	return onlyUser(remote)
}

// onlyUser is the first session, when all of them are the same person's.
func onlyUser(sessions []userSession) (userSession, error) {
	if len(sessions) == 0 {
		return userSession{}, errNobodySignedIn
	}
	for _, s := range sessions[1:] {
		if !strings.EqualFold(s.full(), sessions[0].full()) {
			return userSession{}, errors.New("several people are signed in through Remote Desktop and nobody at the console; name one, with the domain")
		}
	}
	return sessions[0], nil
}
