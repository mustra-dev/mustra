package mdm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Declarative device management, used here for macOS updates: having a Mac
// install a version by a deadline, and its software update settings.
//
// The DeclarativeManagement command (mdm/commands/declarativemanagement.yaml)
// turns it on and afterwards makes the Mac synchronize. The Mac then asks
// through the DeclarativeManagement check-in
// (mdm/checkin/declarativemanagement.yaml) for the tokens, the manifest and
// each declaration, and sends status reports the same way. The bodies inside
// are JSON (declarative/protocol/*.yaml). Mustra speaks it on the device
// channel only.
//
// The declarations are derived from what was asked for, never stored as
// such, so what the Mac is told cannot differ from what the console shows.

// Declaration types (declarative/declarations/).
const (
	declTypeUpdate     = "com.apple.configuration.softwareupdate.enforcement.specific"
	declTypeSettings   = "com.apple.configuration.softwareupdate.settings"
	declTypeStatus     = "com.apple.configuration.management.status-subscriptions"
	declTypeActivation = "com.apple.activation.simple"
)

// Identifiers of mustra's declarations. The update's differs from the one
// written through Fleet (internal/server/fleetmdm_ddm.go).
const (
	declStatusID             = "com.mustra.mdm.status"
	declStatusActivationID   = "com.mustra.mdm.status.activation"
	declUpdateID             = "com.mustra.mdm.update"
	declUpdateActivationID   = "com.mustra.mdm.update.activation"
	declSettingsID           = "com.mustra.mdm.update-settings"
	declSettingsActivationID = "com.mustra.mdm.update-settings.activation"
)

// declarativeFirstMajor is the first macOS with the update declaration.
// Declarative management itself starts at 13, where mustra has no use for it.
const declarativeFirstMajor = 14

// settingsFirstMajor is the first macOS with the settings declaration.
const settingsFirstMajor = 15

// statusItems are the ones a Mac is asked to report (declarative/status/).
// It reports management.declarations and its capabilities unasked, but only
// the latter is documented to be always subscribed.
var statusItems = []string{
	"management.declarations",
	"device.operating-system.version",
	"device.operating-system.build-version",
	"device.operating-system.supplemental.build-version",
	"softwareupdate.pending-version",
	"softwareupdate.install-state",
	"softwareupdate.failure-reason",
	"softwareupdate.device-id", // macOS 15; before that it is reported as an error and costs nothing else
}

// LocalTimeLayout is how TargetLocalDateTime is written: the Mac's own
// time, without a zone.
const LocalTimeLayout = "2006-01-02T15:04:05"

// DeclaredUpdate is a macOS version a Mac is to install by a deadline.
type DeclaredUpdate struct {
	// ID makes every request a new declaration to the Mac, even one that
	// repeats an earlier one, so its answer is about this request.
	ID         string
	Version    string
	Build      string
	Deadline   string // LocalTimeLayout
	DetailsURL string
	CreatedAt  time.Time
}

var (
	targetVersionPattern = regexp.MustCompile(`^[1-9][0-9]{1,2}\.[0-9]{1,3}(\.[0-9]{1,3})?$`)
	targetBuildPattern   = regexp.MustCompile(`^[0-9]{2}[A-Z][0-9]{1,6}[a-z]?$`)
	osVersionPattern     = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){0,3}$`)
	osBuildPattern       = regexp.MustCompile(`^[0-9A-Za-z]{1,16}$`)
)

// Validate checks what an operator typed.
func (u DeclaredUpdate) Validate() error {
	if !targetVersionPattern.MatchString(u.Version) {
		return errors.New("target_version must be a macOS version with its minor number, such as 27.0 or 27.1.2")
	}
	if major := macOSMajor(u.Version); major < declarativeFirstMajor {
		return fmt.Errorf("target_version must be macOS %d or later", declarativeFirstMajor)
	}
	if u.Build != "" && !targetBuildPattern.MatchString(u.Build) {
		return errors.New("target_build must be a build number such as 26B82")
	}
	if _, err := time.Parse(LocalTimeLayout, u.Deadline); err != nil {
		return errors.New("deadline must be a local date and time such as 2027-01-15T18:00:00")
	}
	return ValidateDetailsURL(u.DetailsURL)
}

// ValidateDetailsURL checks the page a person can open to read why; "" is
// none.
func ValidateDetailsURL(s string) error {
	if s == "" {
		return nil
	}
	p, err := url.Parse(s)
	if err != nil || len(s) > 1000 || p.Scheme != "https" || p.Hostname() == "" || p.User != nil {
		return errors.New("details_url must be an https address of at most 1000 characters")
	}
	return nil
}

// InstalledOn reports whether a Mac on this version already has the update:
// the version asked for or a newer one, and with a build, that build.
func (u DeclaredUpdate) InstalledOn(osVersion string, builds ...string) bool {
	if osVersion == "" || VersionNewer(u.Version, osVersion) {
		return false
	}
	return u.Build == "" || VersionNewer(osVersion, u.Version) || slices.Contains(builds, u.Build)
}

// VersionNewer reports whether macOS version a is newer than b. macOS
// numbers have two or three parts ("27.1", "26.7.1"); a missing one is 0.
func VersionNewer(a, b string) bool {
	pa, pb := strings.Split(strings.TrimSpace(a), "."), strings.Split(strings.TrimSpace(b), ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// DeclarativeSupported says why a Mac cannot be told to install a version
// by declaration, or nil when it can. supervised is nil when the Mac has
// not said.
func DeclarativeSupported(osVersion string, supervised *bool, st DeclarativeStatus) error {
	switch major := macOSMajor(osVersion); {
	case major == 0:
		return errors.New("this Mac has not reported its macOS version; send it Device information first")
	case major < declarativeFirstMajor:
		return fmt.Errorf("this Mac runs macOS %s; updating by a deadline needs macOS %d or later", osVersion, declarativeFirstMajor)
	case supervised != nil && !*supervised:
		return errors.New("this Mac says it is not supervised, and macOS takes an update deadline on supervised Macs only")
	case st.CanEnforce != nil && !*st.CanEnforce:
		return errors.New("this Mac says it does not support update deadlines")
	}
	return nil
}

// --- declarations -----------------------------------------------------------

// Declaration is one declaration as the Mac fetches it.
type Declaration struct {
	Type        string
	Identifier  string
	ServerToken string `json:",omitempty"`
	Payload     map[string]any
}

// UpdateDeclaration builds the configuration that makes a Mac install a
// macOS version by deadline.
func UpdateDeclaration(identifier, version, build, deadline, detailsURL string) Declaration {
	p := map[string]any{"TargetOSVersion": version, "TargetLocalDateTime": deadline}
	if build != "" {
		p["TargetBuildVersion"] = build
	}
	if detailsURL != "" {
		p["DetailsURL"] = detailsURL
	}
	return Declaration{Type: declTypeUpdate, Identifier: identifier, Payload: p}
}

// DeclarationSet is everything one Mac is told.
type DeclarationSet struct {
	Activations, Configurations []Declaration
}

// Declarations is the set for a Mac: the status subscription always, and
// the update and the settings when they are asked for.
func Declarations(u *DeclaredUpdate, settings *UpdateSettings) DeclarationSet {
	items := make([]any, len(statusItems))
	for i, n := range statusItems {
		items[i] = map[string]any{"Name": n}
	}
	var s DeclarationSet
	add := func(salt, activationID string, c Declaration) {
		a := Declaration{Type: declTypeActivation, Identifier: activationID, Payload: map[string]any{"StandardConfigurations": []string{c.Identifier}}}
		s.Configurations = append(s.Configurations, c.withToken(salt))
		s.Activations = append(s.Activations, a.withToken(salt))
	}
	add("", declStatusActivationID, Declaration{Type: declTypeStatus, Identifier: declStatusID, Payload: map[string]any{"StatusItems": items}})
	if u != nil {
		add(u.ID, declUpdateActivationID, UpdateDeclaration(declUpdateID, u.Version, u.Build, u.Deadline, u.DetailsURL))
	}
	if settings != nil {
		add("", declSettingsActivationID, Declaration{Type: declTypeSettings, Identifier: declSettingsID, Payload: settings.payload()})
	}
	return s
}

func (d Declaration) withToken(salt string) Declaration {
	b, _ := json.Marshal(d) // a map marshals in key order, so this is stable
	sum := sha256.Sum256(append(b, salt...))
	d.ServerToken = hex.EncodeToString(sum[:])
	return d
}

// Token is the set's DeclarationsToken: it changes when any of them does.
func (s DeclarationSet) Token() string {
	h := sha256.New()
	for _, d := range slices.Concat(s.Activations, s.Configurations) {
		fmt.Fprintf(h, "%s %s\n", d.Identifier, d.ServerToken)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TokensResponse answers the tokens endpoint
// (declarative/protocol/tokensresponse.yaml).
func (s DeclarationSet) TokensResponse(now time.Time) ([]byte, error) {
	return json.Marshal(map[string]any{"SyncTokens": map[string]string{
		"DeclarationsToken": s.Token(), "Timestamp": now.UTC().Format("2006-01-02T15:04:05Z")}})
}

// ItemsResponse answers the declaration-items endpoint
// (declarative/protocol/declarationitemsresponse.yaml).
func (s DeclarationSet) ItemsResponse() ([]byte, error) {
	list := func(ds []Declaration) []map[string]string {
		out := make([]map[string]string, 0, len(ds))
		for _, d := range ds {
			out = append(out, map[string]string{"Identifier": d.Identifier, "ServerToken": d.ServerToken})
		}
		return out
	}
	return json.Marshal(map[string]any{"DeclarationsToken": s.Token(), "Declarations": map[string]any{
		"Activations": list(s.Activations), "Configurations": list(s.Configurations), "Assets": []any{}, "Management": []any{}}})
}

// Find returns the declaration of a kind (the endpoint's second segment)
// and identifier, or nil.
func (s DeclarationSet) Find(kind, identifier string) *Declaration {
	var from []Declaration
	switch kind {
	case "activation":
		from = s.Activations
	case "configuration":
		from = s.Configurations
	}
	for i := range from {
		if from[i].Identifier == identifier {
			return &from[i]
		}
	}
	return nil
}

// Endpoints of the DeclarativeManagement check-in.
const (
	EndpointTokens      = "tokens"
	EndpointItems       = "declaration-items"
	EndpointStatus      = "status"
	EndpointDeclaration = "declaration"
)

// MaxStatusBytes bounds a status report. A full one with the client's
// capabilities is some tens of KB.
const MaxStatusBytes = 1 << 20

// SplitEndpoint reads the check-in's Endpoint; kind and identifier are set
// for a declaration only.
func SplitEndpoint(endpoint string) (name, kind, identifier string, err error) {
	switch endpoint {
	case EndpointTokens, EndpointItems, EndpointStatus:
		return endpoint, "", "", nil
	}
	if parts := strings.SplitN(endpoint, "/", 3); len(endpoint) <= 512 && len(parts) == 3 && parts[0] == EndpointDeclaration && parts[1] != "" && parts[2] != "" {
		return EndpointDeclaration, parts[1], parts[2], nil
	}
	return "", "", "", errors.New("unknown declarative management endpoint")
}

// --- status -----------------------------------------------------------------

// DeclarationStatus is what the Mac made of one declaration
// (declarative/status/management.declarations.yaml).
type DeclarationStatus struct {
	Token  string `json:"token"`
	Active bool   `json:"active"`
	Valid  string `json:"valid"`
	Reason string `json:"reason,omitempty"`
}

// DeclarativeStatus is what is kept of a Mac's status reports: only what
// is shown or decided on, so its size does not depend on what is sent.
type DeclarativeStatus struct {
	// Declarations holds mustra's own, by identifier.
	Declarations map[string]DeclarationStatus `json:"declarations,omitempty"`
	// CanEnforce says whether the Mac lists the update declaration among
	// what it supports; nil until it has listed anything.
	CanEnforce *bool `json:"can_enforce,omitempty"`
	// CanSet is the same for the settings declaration.
	CanSet *bool `json:"can_set,omitempty"`
	// DeviceID is how Apple's list of versions names this model.
	DeviceID          string     `json:"device_id,omitempty"`
	SupplementalBuild string     `json:"supplemental_build,omitempty"`
	PendingVersion    string     `json:"pending_version,omitempty"`
	PendingBuild      string     `json:"pending_build,omitempty"`
	PendingDeadline   string     `json:"pending_deadline,omitempty"`
	InstallState      string     `json:"install_state,omitempty"`
	FailureCount      int        `json:"failure_count,omitempty"`
	FailureReason     string     `json:"failure_reason,omitempty"`
	FailureAt         *time.Time `json:"failure_at,omitempty"`
}

type rawObject = map[string]json.RawMessage

// read decodes one value and reports whether it was there and of the
// expected type. A report is read piece by piece, so one item in a form
// nobody expected does not lose the rest.
func read[T any](raw json.RawMessage) (v T, ok bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return v, false
	}
	return v, json.Unmarshal(raw, &v) == nil
}

func readText(raw json.RawMessage, max int) string {
	s, _ := read[string](raw)
	return cleanText(s, max)
}

// cleanText bounds a string from a device and drops what a database or a
// page should not be given, such as NUL.
func cleanText(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	s = strings.ToValidUTF8(s, "")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s))
}

// MergeStatus applies a status report (declarative/protocol/statusreport.yaml)
// to what is known. A report holds only what changed, unless it says it is
// a full one, which replaces everything. osVersion and build are "" when the
// report does not say.
func MergeStatus(old DeclarativeStatus, data []byte) (st DeclarativeStatus, osVersion, build string, err error) {
	if len(data) > MaxStatusBytes {
		return old, "", "", errors.New("the status report is too large")
	}
	var rep struct {
		StatusItems json.RawMessage
		FullReport  json.RawMessage
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		return old, "", "", fmt.Errorf("decoding status report: %w", err)
	}
	root, ok := read[rawObject](rep.StatusItems)
	if !ok {
		return old, "", "", errors.New("the status report has no StatusItems")
	}
	st = old
	if full, _ := read[bool](rep.FullReport); full {
		st = DeclarativeStatus{CanEnforce: old.CanEnforce, CanSet: old.CanSet, DeviceID: old.DeviceID}
	}
	obj := func(from rawObject, key string) rawObject { o, _ := read[rawObject](from[key]); return o }

	system := obj(obj(root, "device"), "operating-system")
	// As sent, not cleaned: cleaning could make a version out of something else.
	if v, _ := read[string](system["version"]); osVersionPattern.MatchString(v) {
		osVersion = v
	}
	if v, _ := read[string](system["build-version"]); osBuildPattern.MatchString(v) {
		build = v
	}
	if sup := obj(system, "supplemental"); sup["build-version"] != nil {
		st.SupplementalBuild = readText(sup["build-version"], 32)
	}

	update := obj(root, "softwareupdate")
	if p, ok := read[rawObject](update["pending-version"]); ok {
		st.PendingVersion, st.PendingBuild = readText(p["os-version"], 32), readText(p["build-version"], 32)
		st.PendingDeadline = readText(p["target-local-date-time"], 40)
	}
	if id, _ := read[string](update["device-id"]); deviceIDPattern.MatchString(id) {
		st.DeviceID = id
	}
	if s := readText(update["install-state"], 32); s != "" {
		st.InstallState = s
	}
	if f, ok := read[rawObject](update["failure-reason"]); ok {
		st.FailureCount, st.FailureReason, st.FailureAt = 0, readText(f["reason"], maxUpdateText), nil
		if n, _ := read[float64](f["count"]); n >= 1 {
			st.FailureCount = int(min(n, 1000))
		}
		if at, err := time.Parse(time.RFC3339, readText(f["timestamp"], 40)); err == nil && at.Year() > 2000 && at.Year() < 3000 {
			at = at.UTC()
			st.FailureAt = &at
		}
	}

	management := obj(root, "management")
	if payloads := obj(obj(management, "client-capabilities"), "supported-payloads"); payloads != nil {
		if list, ok := read[[]string](obj(payloads, "declarations")["configurations"]); ok {
			enforce, set := slices.Contains(list, declTypeUpdate), slices.Contains(list, declTypeSettings)
			st.CanEnforce, st.CanSet = &enforce, &set
		}
	}
	if decls, ok := read[rawObject](management["declarations"]); ok {
		known := map[string]DeclarationStatus{}
		for id, d := range st.Declarations {
			known[id] = d
		}
		for _, kind := range []string{"activations", "configurations"} {
			list, _ := read[[]json.RawMessage](decls[kind])
			for _, raw := range list {
				d, _ := read[rawObject](raw)
				switch id, _ := read[string](d["identifier"]); id {
				case declStatusID, declStatusActivationID, declUpdateID, declUpdateActivationID, declSettingsID, declSettingsActivationID:
					active, _ := read[bool](d["active"])
					known[id] = DeclarationStatus{Token: readText(d["server-token"], 64), Active: active,
						Valid: readText(d["valid"], 16), Reason: reasonText(d["reasons"])}
				}
			}
		}
		st.Declarations = known
	}
	return st, osVersion, build, nil
}

// reasonText is the first of a declaration's StatusReasons, in words.
func reasonText(raw json.RawMessage) string {
	list, _ := read[[]json.RawMessage](raw)
	for _, e := range list {
		r, _ := read[rawObject](e)
		code, text := readText(r["code"], 100), readText(r["description"], maxUpdateText)
		if text != "" && code != "" {
			return text + " (" + code + ")"
		}
		if text+code != "" {
			return text + code
		}
	}
	return ""
}

// Whether the Mac took the update declaration.
const (
	DeclarationUnknown  = "unknown"  // the Mac has not said
	DeclarationAccepted = "accepted" // valid and active
	DeclarationInactive = "inactive" // known to the Mac, not in force
	DeclarationRejected = "rejected" // invalid, says the Mac
)

// Acceptance is what the Mac said about this very request, and why.
func (u DeclaredUpdate) Acceptance(st DeclarativeStatus) (state, reason string) {
	return Declarations(&u, nil).acceptance(st, declUpdateID, declUpdateActivationID)
}

func (s DeclarationSet) acceptance(st DeclarativeStatus, configurationID, activationID string) (state, reason string) {
	state = DeclarationUnknown
	for _, d := range []*Declaration{s.Find("configuration", configurationID), s.Find("activation", activationID)} {
		got, ok := st.Declarations[d.Identifier]
		if !ok || got.Token != d.ServerToken {
			continue
		}
		if got.Valid == "invalid" {
			return DeclarationRejected, got.Reason
		}
		if d.Identifier == configurationID && got.Valid == "valid" {
			state, reason = DeclarationAccepted, ""
			if !got.Active {
				state, reason = DeclarationInactive, got.Reason
			}
		}
	}
	return state, reason
}

// UpdateWithdrawn and UpdateReplaced end an update asked for by declaration.
const (
	UpdateWithdrawn = "withdrawn"
	UpdateReplaced  = "replaced"
)

// DeclaredReports is what is known of the Mac when judging its update.
type DeclaredReports struct {
	OSVersion, Build string
	Status           DeclarativeStatus
	// TurnedOn says declarative management answers on this Mac; when not,
	// Refused is the Mac's reason if it refused to turn it on.
	TurnedOn bool
	Refused  string
}

// DeclaredProgress works out how an update asked for by declaration stands.
// Like ProgressOf, only the macOS version the Mac reports says "installed".
func DeclaredProgress(u DeclaredUpdate, r DeclaredReports) UpdateProgress {
	st := r.Status
	if u.InstalledOn(r.OSVersion, r.Build, st.SupplementalBuild) {
		return UpdateProgress{State: UpdateInstalled, Percent: 100}
	}
	if !r.TurnedOn {
		if r.Refused != "" {
			return UpdateProgress{State: UpdateFailed, Detail: "the Mac refused declarative management: " + r.Refused}
		}
		return UpdateProgress{State: UpdateWaiting}
	}
	accepted, reason := u.Acceptance(st)
	if accepted == DeclarationRejected {
		if reason == "" {
			reason = "no reason given"
		}
		return UpdateProgress{State: UpdateFailed, Detail: "the Mac rejected it: " + reason}
	}
	// The install state is about whatever update is pending. It counts when
	// that is this version, or when the update failed and is pending no more.
	pending, _, _ := strings.Cut(st.PendingVersion, " ")
	mine := pending != "" && sameVersion(pending, u.Version)
	failure := ""
	if st.FailureCount > 0 && (st.FailureAt == nil || st.FailureAt.After(u.CreatedAt)) {
		failure = st.FailureReason
		if failure == "" {
			failure = "no reason given"
		}
		if st.FailureCount > 1 {
			failure += fmt.Sprintf(" (failed %d times)", st.FailureCount)
		}
	}
	if st.InstallState == "failed" && failure != "" && (mine || pending == "" && accepted != DeclarationUnknown) {
		return UpdateProgress{State: UpdateFailed, Detail: failure}
	}
	if mine {
		detail := ""
		if failure != "" {
			detail = "earlier attempt: " + failure
		}
		switch st.InstallState {
		case "downloading":
			return UpdateProgress{State: UpdateDownloading, Detail: detail}
		case "prepared":
			return UpdateProgress{State: UpdateDownloaded, Percent: 100, Detail: detail}
		case "installing":
			return UpdateProgress{State: UpdateInstalling, Percent: 100, Detail: detail}
		}
	}
	switch accepted {
	case DeclarationAccepted:
		return UpdateProgress{State: UpdateAccepted}
	case DeclarationInactive:
		if reason == "" {
			reason = "the Mac has it but has not put it in force"
		}
		return UpdateProgress{State: UpdateWaiting, Detail: reason}
	}
	return UpdateProgress{State: UpdateWaiting}
}
