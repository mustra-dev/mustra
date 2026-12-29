package mdm

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Check-in message types this slice handles. A device sends them to the
// CheckInURL as a PUT with Content-Type application/x-apple-aspen-mdm-checkin
// (apple/device-management checkin/authenticate.yaml, tokenupdate.yaml,
// checkout.yaml).
const (
	MsgAuthenticate     = "Authenticate"
	MsgTokenUpdate      = "TokenUpdate"
	MsgCheckOut         = "CheckOut"
	MsgUserAuthenticate = "UserAuthenticate"

	// checkin/setbootstraptoken.yaml and getbootstraptoken.yaml: device
	// channel only, and neither carries a Topic.
	MsgSetBootstrapToken = "SetBootstrapToken"
	MsgGetBootstrapToken = "GetBootstrapToken"

	// checkin/declarativemanagement.yaml, on the device channel only; no
	// Topic either. See declarative.go.
	MsgDeclarativeManagement = "DeclarativeManagement"
)

// MaxBootstrapTokenBytes bounds an escrowed token. Apple documents no size;
// a Mac's is a few hundred bytes.
const MaxBootstrapTokenBytes = 16 << 10

// CheckinMessage is the union of the check-in messages' keys that mustra
// reads. Each message sets only its own; the rest stay zero.
type CheckinMessage struct {
	MessageType string `plist:"MessageType"`
	Topic       string `plist:"Topic"`
	UDID        string `plist:"UDID"`

	// Authenticate.
	SerialNumber string `plist:"SerialNumber"`
	Model        string `plist:"Model"`
	ModelName    string `plist:"ModelName"`
	ProductName  string `plist:"ProductName"`
	OSVersion    string `plist:"OSVersion"`
	BuildVersion string `plist:"BuildVersion"`
	DeviceName   string `plist:"DeviceName"`

	// TokenUpdate. Token is the APNs device token, PushMagic the string the
	// push must carry for the device to act on it. UnlockToken is sent by
	// supervised iOS devices only and is not kept in this slice.
	Token                 []byte `plist:"Token"`
	PushMagic             string `plist:"PushMagic"`
	AwaitingConfiguration bool   `plist:"AwaitingConfiguration"`

	// SetBootstrapToken. Missing or empty asks the server to forget it.
	BootstrapToken []byte `plist:"BootstrapToken"`

	// DeclarativeManagement: what the Mac asks for or sends, and, for a
	// status report, its JSON.
	Endpoint string `plist:"Endpoint"`
	Data     []byte `plist:"Data"`

	// The user channel: which local user a TokenUpdate or CheckOut is about.
	UserID        string `plist:"UserID"`
	UserShortName string `plist:"UserShortName"`
	UserLongName  string `plist:"UserLongName"`

	// Apple's User Enrollment, which this server does not offer.
	EnrollmentID     string `plist:"EnrollmentID"`
	EnrollmentUserID string `plist:"EnrollmentUserID"`
}

// udidPattern is what a UDID may look like. Apple documents it as a string;
// Macs send an uppercase hardware UUID (8-4-4-4-12 hex) and iOS devices a
// 40-hex or 8-16 hex form. The pattern bounds it to that alphabet and a
// sane length rather than one shape, because it becomes a key and a path
// segment, not because the format is validated.
var udidPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// ValidUDID reports whether s can be a device's UDID.
func ValidUDID(s string) bool { return udidPattern.MatchString(s) }

// userIDPattern bounds a user's identifier, a GUID on macOS, like
// udidPattern does a device's.
var userIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// ValidUserID reports whether s can name a local user of a Mac.
func ValidUserID(s string) bool { return userIDPattern.MatchString(s) }

// ErrUserChannel marks a user-channel message this server does not take.
// UserAuthenticate is one always: a Mac sends it for a network or mobile
// account, whose password mustra has no way to check, and HTTP 410 is how
// Apple has a server decline to manage such a user. The local user a Mac
// opens a channel for sends TokenUpdate without it.
var ErrUserChannel = errors.New("this user-channel message is not supported")

// ParseCheckin decodes and checks a check-in message. It does not
// authenticate it: VerifyRequest does, and the caller then matches the
// identity to the message's UDID.
func ParseCheckin(body []byte) (*CheckinMessage, error) {
	var m CheckinMessage
	if err := Decode(body, &m); err != nil {
		return nil, err
	}
	switch m.MessageType {
	case MsgAuthenticate, MsgTokenUpdate, MsgCheckOut, MsgSetBootstrapToken, MsgGetBootstrapToken, MsgDeclarativeManagement:
	case MsgUserAuthenticate:
		return &m, ErrUserChannel
	case "":
		return nil, errors.New("check-in message has no MessageType")
	default:
		return &m, fmt.Errorf("unsupported check-in message %q", m.MessageType)
	}
	if m.EnrollmentID != "" || m.EnrollmentUserID != "" {
		return &m, ErrUserChannel
	}
	if m.UserID != "" {
		if m.MessageType != MsgTokenUpdate && m.MessageType != MsgCheckOut {
			return &m, ErrUserChannel
		}
		if !ValidUserID(m.UserID) {
			return nil, errors.New("check-in message has no valid UserID")
		}
	}
	if len(m.BootstrapToken) > MaxBootstrapTokenBytes {
		return nil, errors.New("the bootstrap token is too large")
	}
	// Apple's schema lists no UDID for the bootstrap token messages. The
	// identity that signs them names the Mac either way.
	bootstrap := m.MessageType == MsgSetBootstrapToken || m.MessageType == MsgGetBootstrapToken
	if !ValidUDID(m.UDID) && !(bootstrap && m.UDID == "") {
		return nil, errors.New("check-in message has no valid UDID")
	}
	if m.MessageType == MsgTokenUpdate && (len(m.Token) == 0 || m.PushMagic == "") {
		return nil, errors.New("TokenUpdate without Token and PushMagic")
	}
	if m.MessageType == MsgDeclarativeManagement {
		if _, _, _, err := SplitEndpoint(m.Endpoint); err != nil {
			return nil, err
		}
		if len(m.Data) > MaxStatusBytes {
			return nil, errors.New("the status report is too large")
		}
	}
	return &m, nil
}

// CheckTopic says whether the message names the push topic this server
// enrolled the device under. A device enrolled under another topic is
// another MDM's (or this server's before its push certificate changed
// hands), and pushing to it would never arrive.
func (m *CheckinMessage) CheckTopic(topic string) error {
	if m.MessageType == MsgCheckOut {
		// Check-out carries the topic but is accepted regardless: a device
		// leaving should always be able to say so.
		return nil
	}
	if !strings.EqualFold(m.Topic, topic) {
		return fmt.Errorf("device topic %q is not this server's push topic", m.Topic)
	}
	return nil
}
