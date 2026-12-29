package mdm

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/smallstep/pkcs7"
)

// AccessRightsAll is every right in com.apple.mdm's AccessRights (1 through
// 4096 OR-ed together). The commands in this slice need inspect and
// install profiles (1, 2), lock (4), erase (8), device and security
// queries (16, 1024) and inspect apps (256); asking for all of them now
// avoids re-enrolling every Mac when a later command needs another,
// since a right cannot be added to an installed enrollment.
const AccessRightsAll = 8191

// EnrollmentIdentifier is the enrollment profile's PayloadIdentifier, the
// same on every one this server makes: installing another replaces it, and
// removing it unenrolls the Mac.
const EnrollmentIdentifier = "com.mustra.mdm.enrollment"

// EnrollmentOptions describe one enrollment profile.
type EnrollmentOptions struct {
	// ServerURL and CheckInURL are the console's public URL plus
	// /mdm/connect and /mdm/checkin.
	ServerURL  string
	CheckInURL string
	Topic      string
	Identity   *Identity
	// Organization is shown in System Settings as who manages the Mac.
	Organization string
	// Identifier is the profile's PayloadIdentifier, the same on every
	// enrollment profile this server makes so a re-enrollment replaces the
	// previous one.
	Identifier string
	// UserChannel announces per-user connections. A Mac rejects an update
	// to its enrollment that adds or removes it, so a renewal must say what
	// the profile it replaces said.
	UserChannel bool
}

// Server capabilities an enrollment profile announces
// (mdm/profiles/com.apple.mdm.yaml, ServerCapabilities). Unlike the user
// channel, the bootstrap token may be added to an existing enrollment.
const (
	capBootstrapToken = "com.apple.mdm.bootstraptoken"
	capUserChannel    = "com.apple.mdm.per-user-connections"
)

type payload = map[string]any

// EnrollmentProfile returns the .mobileconfig a Mac installs to enroll: a
// Configuration profile holding the device identity (PKCS#12) and the MDM
// payload pointing at it. Key names follow mdm/profiles/com.apple.mdm.yaml
// and com.apple.security.pkcs12.yaml in apple/device-management.
func EnrollmentProfile(o EnrollmentOptions) ([]byte, error) {
	if o.Identity == nil {
		return nil, errors.New("no device identity")
	}
	if !strings.HasPrefix(o.ServerURL, "https://") || !strings.HasPrefix(o.CheckInURL, "https://") {
		return nil, errors.New("the MDM server and check-in URLs must be https")
	}
	if !strings.HasPrefix(o.Topic, "com.apple.mgmt.") {
		return nil, errors.New("the push topic must start with com.apple.mgmt.")
	}
	if o.Identifier == "" {
		o.Identifier = EnrollmentIdentifier
	}
	org := o.Organization
	if org == "" {
		org = "mustra"
	}
	idUUID := strings.ToUpper(uuid.NewString())
	identity := payload{
		"PayloadType":        "com.apple.security.pkcs12",
		"PayloadVersion":     1,
		"PayloadIdentifier":  o.Identifier + ".identity",
		"PayloadUUID":        idUUID,
		"PayloadDisplayName": "MDM device identity",
		"PayloadContent":     o.Identity.P12,
		"Password":           o.Identity.Password,
	}
	capabilities := []string{capBootstrapToken}
	if o.UserChannel {
		capabilities = append(capabilities, capUserChannel)
	}
	mdm := payload{
		"PayloadType":             "com.apple.mdm",
		"PayloadVersion":          1,
		"PayloadIdentifier":       o.Identifier + ".mdm",
		"PayloadUUID":             strings.ToUpper(uuid.NewString()),
		"PayloadDisplayName":      "Device management",
		"IdentityCertificateUUID": idUUID,
		"Topic":                   o.Topic,
		"ServerURL":               o.ServerURL,
		"CheckInURL":              o.CheckInURL,
		// The server authenticates requests by this header, because a
		// proxy in front of it may end TLS (identity.go).
		"SignMessage":         true,
		"CheckOutWhenRemoved": true,
		"AccessRights":        AccessRightsAll,
		"ServerCapabilities":  capabilities,
	}
	top := payload{
		"PayloadType":         "Configuration",
		"PayloadVersion":      1,
		"PayloadIdentifier":   o.Identifier,
		"PayloadUUID":         strings.ToUpper(uuid.NewString()),
		"PayloadDisplayName":  org + " device management",
		"PayloadDescription":  "Lets " + org + " manage this Mac: read its inventory and security state, install and remove configuration profiles, restart it, update macOS, and, with a second person's approval, lock or erase it.",
		"PayloadOrganization": org,
		"PayloadScope":        "System",
		"PayloadContent":      []any{identity, mdm},
	}
	return Encode(top)
}

// SignProfile wraps a profile in a CMS SignedData, the form macOS shows as
// "Verified" when it trusts the signer. The chain goes in with it so the
// Mac can build the path to a root it knows.
func SignProfile(profile []byte, cert *x509.Certificate, key crypto.PrivateKey, chain []*x509.Certificate) ([]byte, error) {
	sd, err := pkcs7.NewSignedData(profile)
	if err != nil {
		return nil, err
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSignerChain(cert, key, chain, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return sd.Finish()
}

// ProfileInfo is what the library shows about an uploaded profile.
type ProfileInfo struct {
	Identifier   string   `json:"identifier"`
	DisplayName  string   `json:"display_name"`
	Organization string   `json:"organization,omitempty"`
	Description  string   `json:"description,omitempty"`
	PayloadTypes []string `json:"payload_types"`
	Signed       bool     `json:"signed"`
	// UUID is the profile's PayloadUUID, which a Mac reports back in
	// ProfileList: how one version of a profile is told from another.
	UUID string `json:"uuid,omitempty"`
}

// MaxProfileBytes bounds a library profile. Profiles carrying certificates
// and fonts run to a few hundred KB; past this it is not a profile.
const MaxProfileBytes = 1 << 20

// ParseProfile reads a .mobileconfig, signed or not, for the library. It
// refuses what cannot be a configuration profile, and profiles that would
// change the Mac's MDM enrollment itself.
func ParseProfile(data []byte) (*ProfileInfo, error) {
	if len(data) == 0 {
		return nil, errors.New("empty profile")
	}
	if len(data) > MaxProfileBytes {
		return nil, fmt.Errorf("profile larger than %d bytes", MaxProfileBytes)
	}
	content, signed, err := profileContent(data)
	if err != nil {
		return nil, err
	}
	var top struct {
		PayloadType         string           `plist:"PayloadType"`
		PayloadIdentifier   string           `plist:"PayloadIdentifier"`
		PayloadUUID         string           `plist:"PayloadUUID"`
		PayloadDisplayName  string           `plist:"PayloadDisplayName"`
		PayloadOrganization string           `plist:"PayloadOrganization"`
		PayloadDescription  string           `plist:"PayloadDescription"`
		PayloadContent      []map[string]any `plist:"PayloadContent"`
	}
	if err := Decode(content, &top); err != nil {
		return nil, err
	}
	if top.PayloadType != "Configuration" {
		return nil, errors.New("not a configuration profile (PayloadType must be Configuration)")
	}
	if !validIdentifier(top.PayloadIdentifier) {
		return nil, errors.New("the profile has no usable PayloadIdentifier")
	}
	if top.PayloadIdentifier == EnrollmentIdentifier {
		// Installing it would replace the enrollment itself.
		return nil, errors.New("the profile uses the identifier of mustra's own enrollment profile")
	}
	info := &ProfileInfo{Identifier: top.PayloadIdentifier, DisplayName: top.PayloadDisplayName,
		Organization: top.PayloadOrganization, Description: top.PayloadDescription, Signed: signed, UUID: top.PayloadUUID}
	for _, p := range top.PayloadContent {
		t, _ := p["PayloadType"].(string)
		if t == "com.apple.mdm" {
			// Installing it would point the Mac at another server, or
			// replace this server's enrollment with an unsigned copy.
			return nil, errors.New("the profile contains an MDM payload; enrollment is mustra's own profile, not a library profile")
		}
		if t != "" {
			info.PayloadTypes = append(info.PayloadTypes, t)
		}
	}
	if info.DisplayName == "" {
		info.DisplayName = info.Identifier
	}
	return info, nil
}

// profileContent returns a profile's property list, taken out of its
// signature when it has one.
func profileContent(data []byte) (content []byte, signed bool, err error) {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("<plist")) || bytes.HasPrefix(data, []byte("bplist")) {
		return data, false, nil
	}
	p7, err := pkcs7.Parse(data)
	if err != nil {
		return nil, false, errors.New("not a property list or a signed profile")
	}
	if len(p7.Content) == 0 {
		return nil, false, errors.New("the signed profile has no content")
	}
	if err := p7.Verify(); err != nil {
		return nil, false, errors.New("the profile's signature does not verify")
	}
	return p7.Content, true, nil
}

// maxChangedKeys bounds the setting names one payload's change lists.
const maxChangedKeys = 20

// ProfileChanges says what differs between two versions of a profile, for
// its change history. It names payload types and the settings directly in
// them, never a value: a profile holds Wi-Fi passwords and private keys,
// and which setting is a secret cannot be known for every payload type.
func ProfileChanges(before, after []byte) ([]string, error) {
	a, aSigned, err := decodeProfile(before)
	if err != nil {
		return nil, err
	}
	b, bSigned, err := decodeProfile(after)
	if err != nil {
		return nil, err
	}
	out := []string{}
	if keys := changedKeys(a, b); keys != "" {
		out = append(out, "Profile: "+keys)
	}
	pa, orderA := payloadsByKey(a)
	pb, orderB := payloadsByKey(b)
	for _, k := range orderB {
		old, ok := pa[k]
		if !ok {
			out = append(out, "Added payload "+payloadType(pb[k]))
		} else if keys := changedKeys(old, pb[k]); keys != "" {
			out = append(out, payloadType(pb[k])+": "+keys)
		}
	}
	for _, k := range orderA {
		if _, ok := pb[k]; !ok {
			out = append(out, "Removed payload "+payloadType(pa[k]))
		}
	}
	if aSigned != bSigned {
		out = append(out, map[bool]string{true: "Now signed", false: "No longer signed"}[bSigned])
	}
	if len(out) == 0 {
		out = append(out, "No setting changed")
	}
	return out, nil
}

func decodeProfile(data []byte) (map[string]any, bool, error) {
	content, signed, err := profileContent(data)
	if err != nil {
		return nil, false, err
	}
	var top map[string]any
	if err := Decode(content, &top); err != nil {
		return nil, false, err
	}
	return top, signed, nil
}

// payloadsByKey indexes a profile's payloads by what stays the same from
// one version to the next: type and identifier, and a count for repeats.
func payloadsByKey(top map[string]any) (map[string]payload, []string) {
	out, order := map[string]payload{}, []string{}
	list, _ := top["PayloadContent"].([]any)
	for _, e := range list {
		p, ok := e.(map[string]any)
		if !ok {
			continue
		}
		id, _ := p["PayloadIdentifier"].(string)
		base := payloadType(p) + "\x00" + id
		k := base
		for n := 2; out[k] != nil; n++ {
			k = fmt.Sprintf("%s\x00%d", base, n)
		}
		out[k] = p
		order = append(order, k)
	}
	return out, order
}

func payloadType(p payload) string {
	if t, _ := p["PayloadType"].(string); t != "" {
		return t
	}
	return "of unknown type"
}

// changedKeys names the keys that were added, removed or changed, sorted;
// "" when none were. The payload UUID is left out, as tools make a new one
// on every export, and so are the payloads, compared one by one.
func changedKeys(a, b map[string]any) string {
	var added, removed, changed []string
	for k, v := range b {
		old, ok := a[k]
		switch {
		case k == "PayloadUUID", k == "PayloadContent" && b["PayloadType"] == "Configuration":
		case !ok:
			added = append(added, k)
		case !reflect.DeepEqual(old, v):
			changed = append(changed, k)
		}
	}
	for k := range a {
		if _, ok := b[k]; !ok && k != "PayloadUUID" {
			removed = append(removed, k)
		}
	}
	var parts []string
	for _, c := range []struct {
		verb string
		keys []string
	}{{"changed", changed}, {"added", added}, {"removed", removed}} {
		if len(c.keys) == 0 {
			continue
		}
		slices.Sort(c.keys)
		more := ""
		if len(c.keys) > maxChangedKeys {
			more = fmt.Sprintf(" and %d more", len(c.keys)-maxChangedKeys)
			c.keys = c.keys[:maxChangedKeys]
		}
		parts = append(parts, c.verb+" "+strings.Join(c.keys, ", ")+more)
	}
	return strings.Join(parts, "; ")
}
