package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/imageregistry"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

// Container update checks in private registries.
//
// An agent asks registries anonymously. For a registry an operator stored a
// login for, the server asks instead: the login would otherwise have to be on
// every endpoint that runs one of its images, readable by whoever takes over
// one of them. It is sealed for its host, and for the one it signs in at when
// the operator named that, sent only there over https
// (internal/imageregistry), and never returned, logged or put in an error.
//
// The answers are kept in memory and laid over what agents report, both as
// snapshots come in, so groups and Interact see them, and when containers are
// listed.

const (
	containerRegistryEvery = 10 * time.Minute
	// containerRegistryImages bounds how many images one login is used for:
	// their names come from endpoints.
	containerRegistryImages = 1000
)

type containerRegistries struct {
	mu       sync.RWMutex
	checkers map[string]registryChecker // by host
	kick     chan struct{}              // a login was saved
	// client replaces the guarded client in tests, whose registry has a
	// certificate of its own.
	client func(allowed map[string]bool) *http.Client
}

type registryChecker struct {
	*imageregistry.Checker
	made [sha256.Size]byte // of what it was made from
}

func (c *containerRegistries) checker(host string) *imageregistry.Checker {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.checkers[host].Checker
}

// containerRegistryLoop checks what is due; each image is asked about a few
// times a day, however often this runs.
func (s *Server) containerRegistryLoop(ctx context.Context) {
	ticker := time.NewTicker(containerRegistryEvery)
	defer ticker.Stop()
	for {
		if err := s.checkContainerRegistries(ctx); err != nil && ctx.Err() == nil {
			s.logger.Warn("container registry checks failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.registries.kick:
		}
	}
}

func (s *Server) checkContainerRegistries(ctx context.Context) error {
	logins, err := s.store.ListContainerRegistries(ctx)
	if err != nil {
		return err
	}
	allowed := s.webhookAllowedHosts(ctx)
	hosts := map[string]bool{}
	for _, l := range logins {
		hosts[l.Host] = true
	}
	s.registries.mu.Lock()
	maps.DeleteFunc(s.registries.checkers, func(host string, _ registryChecker) bool { return !hosts[host] })
	s.registries.mu.Unlock()
	if len(logins) == 0 {
		return nil
	}
	refs, err := s.containerImages(ctx, hosts)
	if err != nil {
		return err
	}
	for _, l := range logins {
		failure := ""
		checker, err := s.registryChecker(l, allowed)
		if err != nil {
			failure = "The stored login could not be read. Enter it again."
			s.logger.Warn("container registry login not usable", "host", l.Host, "error", err)
		} else {
			mine := refs[l.Host]
			checker.Refresh(ctx, mine)
			for _, ref := range mine {
				if res, ok := checker.Result(ref); ok && res.Failure() != "" {
					failure = ref.Repo + ": " + res.Failure()
					break
				}
			}
			if failure == "" && len(mine) == containerRegistryImages {
				failure = fmt.Sprintf("More than %d images come from here; only that many are checked.", containerRegistryImages)
			}
		}
		if err := s.store.SetContainerRegistryStatus(ctx, l.Host, l.UpdatedAt, len(refs[l.Host]), failure); err != nil {
			return err
		}
	}
	return nil
}

// registryChecker returns the host's checker, a new one when the login or the
// addresses it may connect to have changed.
func (s *Server) registryChecker(l store.ContainerRegistry, allowed map[string]bool) (*imageregistry.Checker, error) {
	if s.vault == nil {
		return nil, errors.New("the credential vault is not configured")
	}
	secret, _, err := s.vault.Open(l.SecretCipher, vault.ContainerRegistryAAD(l.Host, l.SignInHost))
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal([]any{l.SignInHost, l.Username, secret, l.UpdatedAt, slices.Sorted(maps.Keys(allowed))})
	if err != nil {
		return nil, err
	}
	made := sha256.Sum256(raw)
	s.registries.mu.Lock()
	defer s.registries.mu.Unlock()
	if have, ok := s.registries.checkers[l.Host]; ok && have.made == made {
		return have.Checker, nil
	}
	client := guardedHTTPClient(allowed, time.Minute)
	if s.registries.client != nil {
		client = s.registries.client(allowed)
	}
	c := imageregistry.New(s.logger, imageregistry.Options{
		Client: client,
		Login:  &imageregistry.Login{Host: l.Host, SignInHost: l.SignInHost, Username: l.Username, Secret: secret},
		Asker:  "The mustra server",
		Explain: func(err error) string {
			var internal *internalAddressError
			if errors.As(err, &internal) {
				if name, _, _ := strings.Cut(l.SignInHost, ":"); name != "" && strings.EqualFold(internal.host, name) {
					return "The registry's sign-in host is at an internal address. Add it under Administration → Network Allowlists to let the server reach it."
				}
				return "The registry is at an internal address. Add its host under Administration → Network Allowlists to let the server reach it."
			}
			return ""
		},
	})
	if s.registries.checkers == nil {
		s.registries.checkers = map[string]registryChecker{}
	}
	s.registries.checkers[l.Host] = registryChecker{Checker: c, made: made}
	return c, nil
}

// containerImages are the images endpoints run from the given registries,
// those of hosts' own engines first: when there are too many, a user's engine
// must not crowd them out.
func (s *Server) containerImages(ctx context.Context, hosts map[string]bool) (map[string][]imageregistry.Ref, error) {
	rows, err := s.store.ListSensorDataForSensor(ctx, string(proto.SensorContainers))
	if err != nil {
		return nil, err
	}
	type found struct {
		ref  imageregistry.Ref
		user bool
	}
	seen := map[string]found{}
	for _, row := range rows {
		var list []proto.ContainerInfo
		if json.Unmarshal(row.Data, &list) != nil {
			continue
		}
		for _, c := range list {
			ref, ok := checkableImage(c)
			if !ok || !hosts[ref.Domain] {
				continue
			}
			key, user := ref.Domain+"/"+ref.Repo+":"+ref.Tag, c.EngineUser != ""
			if have, ok := seen[key]; !ok || have.user && !user {
				seen[key] = found{ref, user}
			}
		}
	}
	out := map[string][]imageregistry.Ref{}
	for _, user := range []bool{false, true} {
		for _, key := range slices.Sorted(maps.Keys(seen)) {
			f := seen[key]
			if f.user == user && len(out[f.ref.Domain]) < containerRegistryImages {
				out[f.ref.Domain] = append(out[f.ref.Domain], f.ref)
			}
		}
	}
	return out, nil
}

// checkableImage is the registry reference of a container whose image has a
// digest to compare and is not pinned to one.
func checkableImage(c proto.ContainerInfo) (imageregistry.Ref, bool) {
	if c.ImageDigest == "" {
		return imageregistry.Ref{}, false
	}
	ref, err := imageregistry.ParseRef(c.Image)
	return ref, err == nil && ref.Digest == ""
}

// concludeFromRegistry replaces an agent's anonymous answer with the server's
// own, if it has one. A failure here does not replace an answer there: a
// registry can hold public images as well.
func (s *Server) concludeFromRegistry(c *proto.ContainerInfo) {
	ref, ok := checkableImage(*c)
	if !ok {
		return
	}
	checker := s.registries.checker(ref.Domain)
	if checker == nil {
		return
	}
	res, ok := checker.Result(ref)
	if !ok || res.Failure() != "" && (c.Update == proto.ContainerUpToDate || c.Update == proto.ContainerUpdateAvailable) {
		return
	}
	running := c.ImageDigests
	if len(running) == 0 {
		running = []string{c.ImageDigest}
	}
	res.Conclude(c, running)
}

// concludeContainers does that for a snapshot about to be stored.
func (s *Server) concludeContainers(data json.RawMessage) json.RawMessage {
	s.registries.mu.RLock()
	none := len(s.registries.checkers) == 0
	s.registries.mu.RUnlock()
	var list []proto.ContainerInfo
	if none || json.Unmarshal(data, &list) != nil {
		return data
	}
	for i := range list {
		s.concludeFromRegistry(&list[i])
	}
	if out, err := json.Marshal(list); err == nil {
		return out
	}
	return data
}

// --- API -------------------------------------------------------------------

// containerRegistriesResponse is what GET /api/containers/registries answers.
type containerRegistriesResponse struct {
	Registries []store.ContainerRegistry `json:"registries"`
	// VaultConfigured is false when the server has no key to store a secret
	// with, so no login can be saved.
	VaultConfigured bool `json:"vault_configured"`
	CanChange       bool `json:"can_change"` // whether the caller may save and delete
}

func (s *Server) handleListContainerRegistries(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListContainerRegistries(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []store.ContainerRegistry{}
	}
	writeJSONResponse(w, containerRegistriesResponse{Registries: list, VaultConfigured: s.vault != nil,
		CanChange: s.callerMayChange(r.Context(), auth.PermIntegrationsManage)})
}

// containerRegistryRequest is the body of POST /api/containers/registries.
type containerRegistryRequest struct {
	// Host is the registry as image names give it, with a port if they have
	// one: registry.example.com:5000, ghcr.io, docker.io.
	Host string `json:"host" api:"required"`
	// SignInHost is where the registry signs in when that is another host,
	// as for GitLab's: gitlab.example.com. The login goes to these two and
	// nowhere else; changing either takes the secret again.
	SignInHost string `json:"sign_in_host,omitempty"`
	Username   string `json:"username" api:"required"`
	// Secret is a password or, better, a token that can only read. It is
	// stored encrypted and never returned.
	Secret string `json:"secret" api:"required,writeonly"`
}

// registryHost is what an operator typed as image references name it.
func registryHost(raw string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(strings.TrimPrefix(h, "https://"), "/")
	switch h {
	case "index.docker.io", "registry-1.docker.io", "hub.docker.com":
		h = "docker.io"
	}
	if !imageregistry.ValidHost(h) {
		return "", false
	}
	// A name an image reference would take for part of a repository, like
	// "myregistry", could never match an image.
	ref, err := imageregistry.ParseRef(h + "/a/b:1")
	if err != nil || ref.Domain != h {
		return "", false
	}
	return h, true
}

// registrySignInHost is what an operator typed as the host a registry signs in
// at; empty when that is none but the registry's own.
func registrySignInHost(raw, registry string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(h, "https://"), "/"), ":443")
	if h == "" || h == strings.TrimSuffix(registry, ":443") {
		return "", nil
	}
	if registry == "docker.io" {
		if h == "auth.docker.io" {
			return "", nil
		}
		return "", errors.New("Docker Hub signs in at its own host; leave the sign-in host empty")
	}
	if !imageregistry.ValidHost(h) {
		return "", errors.New("sign_in_host must be a host name, with a port if it has one, like gitlab.example.com")
	}
	return h, nil
}

func (s *Server) handleSaveContainerRegistry(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminOr(w, r, auth.PermIntegrationsManage, "change registry logins") {
		return
	}
	if !s.requireVault(w) {
		return
	}
	var req containerRegistryRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	host, ok := registryHost(req.Host)
	if req.Host == "" || !ok {
		http.Error(w, "host must be a registry as image names give it, like registry.example.com:5000 or ghcr.io", http.StatusBadRequest)
		return
	}
	signIn, err := registrySignInHost(req.SignInHost, host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Secret == "" {
		http.Error(w, "a username and a password or token are needed", http.StatusBadRequest)
		return
	}
	if len(req.Username) > 256 || len(req.Secret) > 16<<10 || strings.ContainsAny(req.Username, ":\r\n") || strings.ContainsAny(req.Secret, "\r\n") {
		http.Error(w, "the username or the secret is too long, or has characters no registry accepts", http.StatusBadRequest)
		return
	}
	sealed, err := s.vault.Seal(req.Secret, vault.ContainerRegistryAAD(host, signIn))
	if err != nil {
		http.Error(w, "the login could not be encrypted", http.StatusInternalServerError)
		return
	}
	who := auth.CurrentUser(r.Context()).Username
	saved, err := s.store.SaveContainerRegistry(r.Context(), store.ContainerRegistry{Host: host, SignInHost: signIn, Username: req.Username, SecretCipher: sealed, CreatedBy: who})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "containers.registry_save", Actor: who, Target: host, Severity: "notice",
		Detail: map[string]any{"username": req.Username, "sign_in_host": signIn}})
	select {
	case s.registries.kick <- struct{}{}:
	default: // a check is waiting to start already
	}
	writeJSONResponse(w, saved)
}

func (s *Server) handleDeleteContainerRegistry(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminOr(w, r, auth.PermIntegrationsManage, "change registry logins") {
		return
	}
	host := r.PathValue("host")
	found, err := s.store.DeleteContainerRegistry(r.Context(), host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no login is stored for that registry", http.StatusNotFound)
		return
	}
	// The login stops being used now, not at the next check.
	s.registries.mu.Lock()
	delete(s.registries.checkers, host)
	s.registries.mu.Unlock()
	s.audit(r.Context(), auditEvent{Action: "containers.registry_delete", Actor: auth.CurrentUser(r.Context()).Username, Target: host, Severity: "notice"})
	w.WriteHeader(http.StatusNoContent)
}
