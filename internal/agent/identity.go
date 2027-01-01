package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/updatesig"
)

// This agent's identity on the bus.
//
// Every agent used to log in as the same shared user, with permissions that
// let it publish as, and listen in on, every other agent. Now each one has
// its own credential — its agent ID and a random secret, of which the
// server keeps only a hash — and the broker scopes it to its own subjects.
//
// It gets that credential once, by enrolling:
//
//   - with an enrollment token an administrator created, which the
//     installer leaves in enroll.token beside the identity database; or
//   - automatically, if it still holds the old shared password and the
//     operator still accepts it, by trading the password for a credential.
//
// The credential lives in agent-credential.json beside the identity
// database: mode 0600 on Linux and macOS, and on Windows a file whose DACL
// admits only SYSTEM and Administrators (identity_windows.go). Never an
// environment variable — those are world-readable on Windows and inherited
// by every command the agent runs everywhere.

const (
	credentialFile  = "agent-credential.json"
	enrollTokenFile = "enroll.token"
	updateKeyFile   = "update-signing.pub"
)

// agentCredential is what enrollment produces.
type agentCredential struct {
	AgentID string `json:"agent_id"`
	Secret  string `json:"secret"`
	// UpdateSigningKey is the pinned public key agent updates must be
	// signed with (base64 ed25519).
	UpdateSigningKey string    `json:"update_signing_key,omitempty"`
	EnrolledAt       time.Time `json:"enrolled_at"`
	Via              string    `json:"via"`
}

func (a *Agent) dataDir() string { return filepath.Dir(a.cfg.DataDir) }

func loadCredential(path string) (*agentCredential, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c agentCredential
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("credential file is corrupt: %w", err)
	}
	if !bnats.ValidAgentID(c.AgentID) || c.Secret == "" {
		return nil, errors.New("credential file is incomplete")
	}
	return &c, nil
}

func saveCredential(path string, c agentCredential) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeSecretFile(path, raw)
}

// readEnrollToken returns the token from configuration or the token file.
func (a *Agent) readEnrollToken() string {
	if t := strings.TrimSpace(a.cfg.EnrollToken); t != "" {
		return t
	}
	raw, err := os.ReadFile(filepath.Join(a.dataDir(), enrollTokenFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// installTimeUpdateKey is the signing key the installer delivered over the
// token-authorized install channel, preferred over the one in the
// enrollment reply.
func (a *Agent) installTimeUpdateKey() string {
	if k := strings.TrimSpace(a.cfg.UpdatePubKey); k != "" {
		return k
	}
	raw, err := os.ReadFile(filepath.Join(a.dataDir(), updateKeyFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// updateKey is the pinned key, or nil when there is none. The installer's
// comes first: an administrator ran an install command with a token here, later
// than the enrolment when the two differ, and that is how an endpoint follows a
// deployment whose signing key was replaced.
func (a *Agent) updateKey() ed25519.PublicKey {
	keys := []string{a.installTimeUpdateKey()}
	if a.cred != nil {
		keys = append(keys, a.cred.UpdateSigningKey)
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		pub, err := updatesig.ParsePublicKey(key)
		if err != nil {
			a.logger.Warn("pinned update signing key is unusable", "error", err)
			continue
		}
		return pub
	}
	return nil
}

// errEnrollRefused is a definitive answer: retrying will not help.
var errEnrollRefused = errors.New("enrollment refused")

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// isAuthRefusal says the broker answered and did not accept the credentials.
// It gives the same answer while the control plane is away, which decides
// every connection, so on its own this is no proof that they are bad.
func isAuthRefusal(err error) bool {
	return errors.Is(err, gonats.ErrAuthorization) || strings.Contains(strings.ToLower(err.Error()), "authorization violation")
}

// enrollOnce opens a short-lived connection authenticated with the token
// (or, legacy, the shared password) and asks for a credential.
func (a *Agent) enrollOnce(ctx context.Context, priorID, token string, legacy bool) (*agentCredential, error) {
	return a.enrollIf(ctx, priorID, token, legacy, nil)
}

// enrollIf is enrollOnce with a last check: stillNeeded runs once the token
// has been accepted and before it is spent, and an error from it ends the
// enrolment with the token unused.
func (a *Agent) enrollIf(ctx context.Context, priorID, token string, legacy bool, stillNeeded func() error) (*agentCredential, error) {
	nonce := newNonce()
	creds := bnats.Creds{CAFile: a.cfg.NATSCreds.CAFile, InboxPrefix: bnats.EnrollInboxPrefix(nonce)}
	subject := bnats.EnrollToken()
	req := proto.EnrollRequest{PriorAgentID: priorID, Info: a.info}
	if legacy {
		creds.User, creds.Password = bnats.LegacyEnrollUser(nonce), a.cfg.NATSCreds.Password
		subject = bnats.EnrollLegacy()
	} else {
		creds.User, creds.Password = bnats.EnrollUser(nonce), token
		req.Token = token
	}
	nc, err := bnats.ConnectWithCreds(a.cfg.NATSURL, "enroll:"+a.info.Hostname, creds, a.logger)
	if err != nil {
		if isAuthRefusal(err) {
			return nil, fmt.Errorf("%w: the broker did not accept the %s", errEnrollRefused,
				map[bool]string{true: "legacy shared credential", false: "enrollment token"}[legacy])
		}
		return nil, err
	}
	defer nc.Close()
	if stillNeeded != nil {
		if err := stillNeeded(); err != nil {
			return nil, err
		}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	msg, err := nc.RequestWithContext(rctx, subject, payload)
	if err != nil {
		return nil, err
	}
	var resp proto.EnrollResponse
	if err := json.Unmarshal(msg.Data, &resp); err != nil {
		return nil, fmt.Errorf("malformed enrolment reply: %w", err)
	}
	if !resp.OK {
		return nil, fmt.Errorf("%w: %s", errEnrollRefused, resp.Error)
	}
	if !bnats.ValidAgentID(resp.AgentID) || resp.Secret == "" {
		return nil, errors.New("enrolment reply is incomplete")
	}
	key := a.installTimeUpdateKey()
	if key == "" {
		key = resp.UpdateSigningKey
	} else if resp.UpdateSigningKey != "" && resp.UpdateSigningKey != key {
		// The installer's key came over the token-authorized console
		// channel; it wins, and a disagreement is worth an operator's look.
		a.logger.Warn("the server's update signing key differs from the one the installer pinned; keeping the installer's")
	}
	via := "token"
	if legacy {
		via = "legacy"
	}
	return &agentCredential{AgentID: resp.AgentID, Secret: resp.Secret, UpdateSigningKey: key,
		EnrolledAt: time.Now().UTC(), Via: via}, nil
}

// establishIdentity loads or obtains this agent's credential and returns
// the connection credentials to use. A nil credential with no error means
// the agent runs on the legacy shared password (or, in development, none).
func (a *Agent) establishIdentity(ctx context.Context, priorID string) (bnats.Creds, error) {
	credPath := filepath.Join(a.dataDir(), credentialFile)
	cred, err := loadCredential(credPath)
	if err != nil {
		// A new token is how an administrator repairs this endpoint; it
		// used to be ignored, and the agent exited on the same file again.
		if a.readEnrollToken() == "" {
			return bnats.Creds{}, fmt.Errorf("%s: %w", credPath, err)
		}
		a.logger.Warn("the credential file cannot be used; enrolling again with the token", "path", credPath, "error", err)
		cred = nil
	}
	loaded := cred != nil
	if cred == nil {
		if token := a.readEnrollToken(); token != "" {
			cred, err = a.enrollWithRetry(ctx, priorID, token, false, 0)
			if err != nil {
				return bnats.Creds{}, fmt.Errorf("enroll with token: %w", err)
			}
		} else if a.cfg.NATSCreds.Password != "" {
			// Trading the shared password for an identity of its own. A
			// server that predates enrollment, or an operator who has
			// already switched the shared credential off, answers no; the
			// first means carrying on as before.
			cred, err = a.enrollWithRetry(ctx, priorID, "", true, 3)
			if err != nil {
				a.logger.Warn("could not trade the shared credential for an identity of its own; continuing on the shared credential",
					"error", err)
				cred = nil
			}
		}
		if cred != nil {
			if err := saveCredential(credPath, *cred); err != nil {
				return bnats.Creds{}, fmt.Errorf("save credential: %w", err)
			}
			a.logger.Info("enrolled: this agent now has its own credential", "agent_id", cred.AgentID, "via", cred.Via)
			a.scrubLegacyCredential()
		}
	}
	if cred != nil {
		// A token this agent did not need stays until its credential has
		// been accepted (Run): if it was revoked, the token is the way back.
		if !loaded {
			a.dropEnrollToken()
		}
		a.cred = cred
		return a.credentialCreds(), nil
	}
	return a.cfg.NATSCreds, nil
}

// credentialCreds is how this agent connects as itself.
func (a *Agent) credentialCreds() bnats.Creds {
	return bnats.Creds{CAFile: a.cfg.NATSCreds.CAFile, User: a.cred.AgentID, Password: a.cred.Secret,
		InboxPrefix: bnats.AgentInboxPrefix(a.cred.AgentID)}
}

// dropEnrollToken removes a token that is spent or no longer needed.
func (a *Agent) dropEnrollToken() {
	_ = os.Remove(filepath.Join(a.dataDir(), enrollTokenFile))
}

// errCredentialAccepted: the credential works after all.
var errCredentialAccepted = errors.New("the credential is accepted again")

// replaceRefusedCredential enrolls again with the token a reinstall left,
// once the broker has refused this agent's own credential: it was revoked, or
// the server no longer has it. The console tells the administrator to
// reinstall with a new token, and an agent that then kept to its revoked
// credential could never come back.
//
// The broker refuses everyone while the control plane is away. So the token
// is spent only after it was accepted, which shows somebody is deciding, and
// the credential was then refused once more.
func (a *Agent) replaceRefusedCredential(ctx context.Context, priorID string) error {
	token := a.readEnrollToken()
	if a.cred == nil || token == "" {
		return errors.New("no enrollment token to replace the credential with")
	}
	cred, err := a.enrollIf(ctx, priorID, token, false, func() error {
		nc, err := bnats.ConnectWithCreds(a.cfg.NATSURL, "agent:"+a.info.Hostname, a.credentialCreds(), a.logger)
		if err == nil {
			nc.Close()
			return errCredentialAccepted
		}
		if !isAuthRefusal(err) {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := saveCredential(filepath.Join(a.dataDir(), credentialFile), *cred); err != nil {
		return fmt.Errorf("save credential: %w", err)
	}
	a.logger.Warn("this agent's credential was refused; enrolled again with the token, as a new endpoint",
		"refused", a.cred.AgentID, "agent_id", cred.AgentID)
	a.cred = cred
	a.dropEnrollToken()
	return nil
}

// enrollWithRetry retries network failures, with backoff, until ctx ends
// or (when limit > 0) limit attempts have been made. A definitive refusal
// is returned at once.
func (a *Agent) enrollWithRetry(ctx context.Context, priorID, token string, legacy bool, limit int) (*agentCredential, error) {
	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		cred, err := a.enrollOnce(ctx, priorID, token, legacy)
		if err == nil {
			return cred, nil
		}
		if errors.Is(err, errEnrollRefused) || (limit > 0 && attempt >= limit) {
			return nil, err
		}
		a.logger.Warn("enrolment attempt failed, retrying", "error", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// legacyEnrollRetryLoop keeps trying to move off the shared credential
// while the agent runs on it, and asks for a restart once it has, so the
// agent reconnects as itself.
func (a *Agent) legacyEnrollRetryLoop(ctx context.Context, priorID string, restart func()) {
	if a.cred != nil || a.cfg.NATSCreds.Password == "" {
		return
	}
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cred, err := a.enrollOnce(ctx, priorID, "", true)
		if err != nil {
			a.logger.Debug("still on the shared credential", "error", err)
			continue
		}
		if err := saveCredential(filepath.Join(a.dataDir(), credentialFile), *cred); err != nil {
			a.logger.Error("save credential", "error", err)
			continue
		}
		a.logger.Info("enrolled: restarting to reconnect with this agent's own credential", "agent_id", cred.AgentID)
		a.scrubLegacyCredential()
		restart()
		return
	}
}

// scrubLegacyCredential removes the shared password from where older
// installers left it, once this agent no longer needs it.
func (a *Agent) scrubLegacyCredential() {
	exe, err := os.Executable()
	if err == nil {
		path := filepath.Join(filepath.Dir(exe), "agent.env")
		if raw, err := os.ReadFile(path); err == nil {
			var keep []string
			for _, line := range strings.Split(string(raw), "\n") {
				key, _, _ := strings.Cut(strings.TrimSpace(line), "=")
				if isLegacyCredentialKey(key) {
					continue
				}
				keep = append(keep, line)
			}
			if body := strings.TrimSpace(strings.Join(keep, "\n")); body == "" {
				_ = os.Remove(path)
			} else {
				_ = writeSecretFile(path, []byte(body+"\n"))
			}
		}
	}
	scrubMachineCredential(a.logger)
}

func isLegacyCredentialKey(key string) bool {
	switch strings.TrimSpace(key) {
	case "MUSTRA_NATS_USER", "MUSTRA_NATS_PASSWORD", "BEACON_NATS_USER", "BEACON_NATS_PASSWORD":
		return true
	}
	return false
}
