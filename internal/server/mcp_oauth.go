package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// OAuth 2.1 for the MCP endpoint, as the Model Context Protocol's
// authorization specification asks of a server (revision 2026-07-28): an AI
// client that cannot be given a token sends the person's browser here, they
// sign in as they always do, and a page asks whether to let the client in.
// mustra is both the resource (RFC 9728) and its authorization server
// (RFC 8414).
//
// It is off until an administrator turns it on. Everything a client says
// about itself is its own claim: anybody can register one (RFC 7591), so
// the page that asks shows where the answer goes, nothing is ever granted
// without that page, and a request that is wrong stays on it rather than
// being sent on to an address nobody has agreed to.
//
// What comes out is a token for the MCP endpoint and nothing else, within
// what the person may do at each call (auth/mcpoauth.go).

const (
	settingMCPOAuth = "mcp.oauth_enabled"

	mcpAuthorizePath = "/oauth/authorize"

	mcpCodeLife    = 2 * time.Minute
	mcpAccessLife  = time.Hour
	mcpRefreshLife = 30 * 24 * time.Hour  // unused for this long, a client signs in again
	mcpGrantLife   = 180 * 24 * time.Hour // and at the latest after this
	mcpConsentLife = 15 * time.Minute

	// mcpMaxAuthorizeURL is what the sign-in page can carry through as the
	// place to return to (auth.SafeNext).
	mcpMaxAuthorizeURL = 2048
	mcpMaxRedirects    = 10
	mcpMaxRedirectLen  = 512

	mcpUnusedClients = 500
	// Requests a minute. Registration writes a row for anybody who asks.
	mcpRegistersPerIP     = 20
	mcpRegistersPerMinute = 60
	mcpTokenCallsPerIP    = 300
	mcpMetadataFetches    = 20
)

// mcpOAuthResource is the MCP endpoint's public URL, or "" while OAuth is
// off. The configured URL, never the request's Host header: it is what
// tokens are bound to and where clients are sent.
func (s *Server) mcpOAuthResource(ctx context.Context) string {
	if s.store == nil {
		return ""
	}
	on, err := s.store.GetSetting(ctx, settingMCPOAuth)
	if err != nil || on != "true" {
		return ""
	}
	base, err := s.agentPublicURL(ctx)
	if err != nil {
		return ""
	}
	return base + auth.MCPPath
}

// mcpIssuer is this server as an OAuth issuer, or "" while OAuth is off.
func (s *Server) mcpIssuer(ctx context.Context) string {
	return strings.TrimSuffix(s.mcpOAuthResource(ctx), auth.MCPPath)
}

// withMCPOAuth answers 404 while OAuth is off, as if none of it existed.
func (s *Server) withMCPOAuth(next func(w http.ResponseWriter, r *http.Request, issuer string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		issuer := s.mcpIssuer(r.Context())
		if issuer == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r, issuer)
	}
}

func (s *Server) handleMCPResourceMetadata(w http.ResponseWriter, _ *http.Request, issuer string) {
	writeJSONResponse(w, map[string]any{
		"resource":                 issuer + auth.MCPPath,
		"authorization_servers":    []string{issuer},
		"scopes_supported":         []string{auth.MCPScopeRead},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "mustra",
	})
}

func (s *Server) handleMCPAuthServerMetadata(w http.ResponseWriter, _ *http.Request, issuer string) {
	writeJSONResponse(w, map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         issuer + mcpAuthorizePath,
		"token_endpoint":                                 issuer + "/oauth/token",
		"registration_endpoint":                          issuer + "/oauth/register",
		"revocation_endpoint":                            issuer + "/oauth/revoke",
		"scopes_supported":                               []string{auth.MCPScopeRead, auth.MCPScopeRequest},
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	})
}

// mcpOAuthError is an error answer as RFC 6749 and RFC 7591 shape it.
func mcpOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": description})
}

// mcpOAuthFailed answers a failure of ours. These callers are strangers, so
// what went wrong goes to the log only.
func (s *Server) mcpOAuthFailed(w http.ResponseWriter, err error) {
	s.logger.Error("mcp oauth request failed", "error", err)
	mcpOAuthError(w, http.StatusInternalServerError, "server_error", "something went wrong here; try again")
}

// mcpOAuthBusy answers a caller past its limit; false means go ahead.
func (s *Server) mcpOAuthBusy(w http.ResponseWriter, key string, perMinute int) bool {
	wait := s.mcpOAuthCalls.take(key, perMinute, time.Now())
	if wait == 0 {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	mcpOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many requests; try again shortly")
	return true
}

// --- clients ---------------------------------------------------------------

// mcpClientName is what a client calls itself, made safe to show in a
// sentence: one line, no invisible or direction-changing characters.
func mcpClientName(raw string) string {
	name := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, raw)), " ")
	if name == "" {
		return "Unnamed client"
	}
	return clipUTF8(name, 60)
}

func mcpLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// mcpAbsoluteURL parses an absolute URL whose host can be shown to somebody
// as it is: no credentials in front of it and no look-alike letters.
func mcpAbsoluteURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || strings.Contains(raw, "#") {
		return nil, false
	}
	if host := u.Hostname(); net.ParseIP(host) == nil && !hostnamePattern.MatchString(host) {
		return nil, false
	}
	return u, true
}

// mcpValidRedirect accepts https, and plain http to the person's own
// computer. A private app scheme is refused: any program can claim one.
func mcpValidRedirect(raw string) bool {
	if raw == "" || len(raw) > mcpMaxRedirectLen {
		return false
	}
	u, ok := mcpAbsoluteURL(raw)
	return ok && (u.Scheme == "https" || (u.Scheme == "http" && mcpLoopback(u.Hostname())))
}

// mcpRedirectMatches compares a redirect URI with a registered one: exactly,
// except that a program on the person's own computer listens on whatever
// port is free (RFC 8252, section 7.3).
func mcpRedirectMatches(registered, asked string) bool {
	if registered == asked {
		return true
	}
	a, okA := mcpAbsoluteURL(registered)
	b, okB := mcpAbsoluteURL(asked)
	return okA && okB && a.Scheme == "http" && b.Scheme == "http" && mcpLoopback(a.Hostname()) && a.Hostname() == b.Hostname() &&
		a.EscapedPath() == b.EscapedPath() && a.RawQuery == b.RawQuery && a.ForceQuery == b.ForceQuery
}

// mcpClientMetadata is what a client says about itself, when registering or
// in its metadata document.
type mcpClientMetadata struct {
	ClientID                string   `json:"client_id"`
	ClientName              string   `json:"client_name"`
	ClientSecret            string   `json:"client_secret"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	// Some clients prefer to sign and say here that they can do without.
	AuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

func (m mcpClientMetadata) validRedirects() bool {
	return len(m.RedirectURIs) > 0 && len(m.RedirectURIs) <= mcpMaxRedirects &&
		!slices.ContainsFunc(m.RedirectURIs, func(u string) bool { return !mcpValidRedirect(u) })
}

// handleMCPRegister is dynamic client registration (RFC 7591), which the
// specification keeps for clients that have no metadata document. A client
// gets an identifier and never a secret: it could not keep one.
func (s *Server) handleMCPRegister(w http.ResponseWriter, r *http.Request, _ string) {
	if s.mcpOAuthBusy(w, "register "+auth.ClientIP(r), mcpRegistersPerIP) || s.mcpOAuthBusy(w, "register", mcpRegistersPerMinute) {
		return
	}
	var m mcpClientMetadata
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON object of client metadata")
		return
	}
	if !m.validRedirects() {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "give one to ten redirect_uris, each https or http on localhost")
		return
	}
	if len(m.GrantTypes) > 0 && !slices.Contains(m.GrantTypes, "authorization_code") {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "only the authorization_code grant is offered")
		return
	}
	c := store.MCPOAuthClient{ID: idgen.New("mcpc-"), Kind: "registered", Name: mcpClientName(m.ClientName), RedirectURIs: m.RedirectURIs}
	if err := s.auditStrict(r.Context(), auditEvent{Action: "mcp_oauth.client_registered", Actor: "unauthenticated", Target: c.Name,
		Detail: map[string]any{"client_id": c.ID, "redirect_uris": c.RedirectURIs, "ip": auth.ClientIP(r)}}); err != nil {
		mcpOAuthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the registration could not be recorded")
		return
	}
	if err := s.store.RegisterMCPOAuthClient(r.Context(), c, mcpUnusedClients); err != nil {
		s.mcpOAuthFailed(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"client_id": c.ID, "client_id_issued_at": time.Now().Unix(), "client_name": c.Name, "redirect_uris": c.RedirectURIs,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none",
	})
}

// --- the authorization request ---------------------------------------------

// mcpAuthRequest is a validated authorization request.
type mcpAuthRequest struct {
	Client      store.MCPOAuthClient
	RedirectURI string
	State       string
	Challenge   string
	Resource    string
	WantsAsk    bool // it asked for mcp:request as well
}

// mcpAuthProblem is why an authorization request cannot be granted. Code is
// set once the client and its redirect URI are known to belong together:
// only then may the client be told.
type mcpAuthProblem struct {
	Message string
	Code    string
}

var pkceChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func (s *Server) mcpParseAuthorize(ctx context.Context, rawQuery, issuer, who string) (mcpAuthRequest, *mcpAuthProblem) {
	var req mcpAuthRequest
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return req, &mcpAuthProblem{Message: "The request is malformed."}
	}
	for k, v := range q {
		// Which of two would count is anybody's guess, so neither does.
		if len(v) > 1 {
			return req, &mcpAuthProblem{Message: "The request gives " + clipUTF8(k, 40) + " more than once."}
		}
	}
	client, problem := s.mcpClient(ctx, q.Get("client_id"), who)
	if problem != "" {
		return req, &mcpAuthProblem{Message: problem}
	}
	req.Client, req.RedirectURI, req.State = *client, q.Get("redirect_uri"), q.Get("state")
	if !mcpValidRedirect(req.RedirectURI) ||
		!slices.ContainsFunc(client.RedirectURIs, func(u string) bool { return mcpRedirectMatches(u, req.RedirectURI) }) {
		return req, &mcpAuthProblem{Message: "The address to return to is not one this client registered."}
	}
	if q.Get("response_type") != "code" {
		return req, &mcpAuthProblem{"The client asked for a kind of answer mustra does not give.", "unsupported_response_type"}
	}
	if q.Get("code_challenge_method") != "S256" || !pkceChallenge.MatchString(q.Get("code_challenge")) {
		return req, &mcpAuthProblem{"The client did not protect its request with PKCE (S256), which mustra requires.", "invalid_request"}
	}
	req.Challenge = q.Get("code_challenge")
	req.Resource = issuer + auth.MCPPath
	// Clients from before the specification required it leave it out; there
	// is only one resource it could be.
	if res := q.Get("resource"); res != "" && strings.TrimSuffix(res, "/") != req.Resource {
		return req, &mcpAuthProblem{"The client asked for access to something else than this server's MCP endpoint.", "invalid_target"}
	}
	req.WantsAsk = slices.Contains(strings.Fields(q.Get("scope")), auth.MCPScopeRequest)
	return req, nil
}

// mcpClient finds the client an authorization request names: one that
// registered here, or one whose identifier is the address of its metadata
// document. Otherwise it says why not.
func (s *Server) mcpClient(ctx context.Context, id, who string) (*store.MCPOAuthClient, string) {
	if id == "" {
		return nil, "The request does not say which client it is from."
	}
	if strings.HasPrefix(id, "https://") {
		if s.mcpMetadata.get(id, time.Now()) == nil && s.mcpOAuthCalls.take("metadata "+who, mcpMetadataFetches, time.Now()) != 0 {
			return nil, "Too many clients tried in a row. Wait a minute and try again."
		}
		c, err := s.mcpMetadataClient(ctx, id)
		if err != nil {
			s.logger.Info("mcp client metadata refused", "client_id", clipUTF8(id, 200), "error", err)
			return nil, "mustra could not verify this client: " + err.Error() + "."
		}
		return c, ""
	}
	c, err := s.store.GetMCPOAuthClient(ctx, id)
	if err != nil {
		s.logger.Error("mcp client lookup failed", "error", err)
		return nil, "The client could not be looked up. Try again."
	}
	if c == nil || c.Kind != "registered" {
		return nil, "This client is not registered here, or no longer: clients nobody lets in are removed after a day. Remove the connection in the client and add it again."
	}
	return c, ""
}

// mcpReturnURL is the client's redirect URI with an answer added.
func mcpReturnURL(req mcpAuthRequest, issuer string, answer url.Values) string {
	if req.State != "" {
		answer.Set("state", req.State)
	}
	// So a client that talks to several servers can tell who answered (RFC 9207).
	answer.Set("iss", issuer)
	sep := "?"
	if strings.Contains(req.RedirectURI, "?") {
		sep = "&"
	}
	return req.RedirectURI + sep + answer.Encode()
}

// mcpConsentKey signs consent tickets. It is new on every start; a page left
// open across a restart has to be loaded again.
var mcpConsentKey = func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand read failed: " + err.Error())
	}
	return b
}()

// mcpConsentTicket ties a decision to the page it was made on: this person
// was shown this request from a client of this name. Without one a decision
// is refused, whatever else a request to that route carries.
func mcpConsentTicket(userID, rawQuery, clientName string, expires time.Time) string {
	exp := strconv.FormatInt(expires.Unix(), 10)
	mac := hmac.New(sha256.New, mcpConsentKey)
	raw, _ := json.Marshal([]string{userID, rawQuery, clientName, exp})
	mac.Write(raw)
	return exp + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func mcpConsentTicketValid(ticket, userID, rawQuery, clientName string, now time.Time) bool {
	exp, _, _ := strings.Cut(ticket, ".")
	n, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || now.Unix() > n {
		return false
	}
	return hmac.Equal([]byte(ticket), []byte(mcpConsentTicket(userID, rawQuery, clientName, time.Unix(n, 0))))
}

// mcpAuthorizePage serves the page that asks, behind sign-in. A request
// longer than sign-in can carry through is refused here, where it can still
// say so: the person would otherwise land on the home page.
func (s *Server) mcpAuthorizePage(signedIn http.Handler) http.HandlerFunc {
	return s.withMCPOAuth(func(w http.ResponseWriter, r *http.Request, _ string) {
		if len(r.URL.RequestURI()) > mcpMaxAuthorizeURL {
			http.Error(w, "this client's sign-in request is too long", http.StatusRequestURITooLong)
			return
		}
		signedIn.ServeHTTP(w, r)
	})
}

// mcpConsent is what the consent page shows.
type mcpConsent struct {
	// ClientName is what the client calls itself: its own claim.
	ClientName string `json:"client_name"`
	// ClientHost is the site that publishes the client's metadata document,
	// or empty for a client that registered itself.
	ClientHost string `json:"client_host"`
	// RedirectHost is where the browser goes with the answer.
	RedirectHost string `json:"redirect_host"`
	// Local is true when that is a program on the person's own computer.
	Local    bool   `json:"local"`
	Username string `json:"username"`
	// MayRequest is true when the person holds a permission the client
	// could ask for changes with.
	MayRequest bool `json:"may_request"`
	// AskedRequest is true when the client asked for that itself.
	AskedRequest bool `json:"asked_request"`
	// Ticket goes back with the decision.
	Ticket string `json:"ticket"`
	// Problem is why the request cannot be granted; ReturnURL then tells
	// the client, if the person chooses to go back to it.
	Problem   string `json:"problem,omitempty"`
	ReturnURL string `json:"return_url,omitempty"`
}

// mcpConsentUser is the person deciding. A token must not let a client in.
func mcpConsentUser(w http.ResponseWriter, r *http.Request) *store.User {
	u := auth.CurrentUser(r.Context())
	if _, isToken := auth.TokenPermissions(r.Context()); isToken || u == nil || u.ID == auth.APITokenUserID {
		http.Error(w, "only a signed-in person can connect an AI client or manage their own, not an API token", http.StatusForbidden)
		return nil
	}
	return u
}

func (s *Server) mcpMayRequest(ctx context.Context, u *store.User) bool {
	for _, p := range auth.MCPScopePermissions(auth.MCPScopeRequest) {
		if ok, err := s.auth.HasPermission(ctx, u, p); err == nil && ok {
			return true
		}
	}
	return false
}

// handleMCPConsent describes an authorization request: query is the consent
// page's own query string, as the client sent the browser there with it.
func (s *Server) handleMCPConsent(w http.ResponseWriter, r *http.Request) {
	u := mcpConsentUser(w, r)
	if u == nil {
		return
	}
	issuer := s.mcpIssuer(r.Context())
	if issuer == "" {
		http.Error(w, "signing in from AI clients is turned off", http.StatusNotFound)
		return
	}
	query := r.URL.Query().Get("query")
	req, problem := s.mcpParseAuthorize(r.Context(), query, issuer, u.ID)
	if problem != nil && problem.Code == "" {
		http.Error(w, problem.Message, http.StatusBadRequest)
		return
	}
	redirect, _ := url.Parse(req.RedirectURI)
	out := mcpConsent{ClientName: req.Client.Name, ClientHost: mcpClientHost(req.Client.ID), RedirectHost: redirect.Host,
		Local: mcpLoopback(redirect.Hostname()), Username: u.Username, MayRequest: s.mcpMayRequest(r.Context(), u), AskedRequest: req.WantsAsk}
	if problem != nil {
		out.Problem = problem.Message
		out.ReturnURL = mcpReturnURL(req, issuer, url.Values{"error": {problem.Code}})
	} else {
		out.Ticket = mcpConsentTicket(u.ID, query, req.Client.Name, time.Now().Add(mcpConsentLife))
	}
	writeJSONResponse(w, out)
}

// mcpClientHost is the site behind a client identifier that is a URL.
func mcpClientHost(clientID string) string {
	if u, err := url.Parse(clientID); err == nil && u.Scheme == "https" {
		return u.Host
	}
	return ""
}

// mcpConsentDecision is the body of POST /api/oauth/authorize.
type mcpConsentDecision struct {
	// Query is the consent page's own query string, as the client sent it.
	Query string `json:"query" api:"required"`
	// Ticket is the one GET /api/oauth/authorize gave for that query.
	Ticket string `json:"ticket" api:"required"`
	Allow  bool   `json:"allow"`
	// Request also lets the client ask for changes, each of which waits
	// for somebody else's approval. Without it the client can only read.
	Request bool `json:"request"`
}

type mcpConsentResult struct {
	// RedirectTo is where to send the browser: back to the client.
	RedirectTo string `json:"redirect_to"`
}

func (s *Server) handleMCPConsentDecision(w http.ResponseWriter, r *http.Request) {
	u := mcpConsentUser(w, r)
	if u == nil {
		return
	}
	ctx := r.Context()
	issuer := s.mcpIssuer(ctx)
	if issuer == "" {
		http.Error(w, "signing in from AI clients is turned off", http.StatusNotFound)
		return
	}
	// Not a type a form on another page could send.
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "send JSON", http.StatusUnsupportedMediaType)
		return
	}
	var d mcpConsentDecision
	if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	req, problem := s.mcpParseAuthorize(ctx, d.Query, issuer, u.ID)
	if problem != nil {
		http.Error(w, problem.Message, http.StatusBadRequest)
		return
	}
	if !mcpConsentTicketValid(d.Ticket, u.ID, d.Query, req.Client.Name, time.Now()) {
		http.Error(w, "this page is out of date; start again from the client", http.StatusConflict)
		return
	}
	detail := map[string]any{"client_id": req.Client.ID, "redirect_uri": req.RedirectURI}
	if !d.Allow {
		s.audit(ctx, auditEvent{Action: "mcp_oauth.denied", Actor: u.Username, Target: req.Client.Name, Outcome: "denied", Severity: "notice", Detail: detail})
		writeJSONResponse(w, mcpConsentResult{RedirectTo: mcpReturnURL(req, issuer, url.Values{"error": {"access_denied"}})})
		return
	}
	scope := auth.MCPScopeRead
	if d.Request {
		if !s.mcpMayRequest(ctx, u) {
			http.Error(w, "you hold neither deploy.manage nor patches.manage, so the client cannot ask for changes on your behalf", http.StatusForbidden)
			return
		}
		scope += " " + auth.MCPScopeRequest
	}
	now := time.Now()
	g := store.MCPOAuthGrant{ID: idgen.New(auth.MCPGrantPrefix), ClientID: req.Client.ID, ClientName: req.Client.Name, UserID: u.ID,
		RedirectURI: req.RedirectURI, Resource: req.Resource, Scope: scope, ExpiresAt: now.Add(mcpGrantLife)}
	code, hash := newMCPSecret("")
	detail["grant_id"], detail["scope"] = g.ID, scope
	if !s.auditIdentity(w, r, "mcp_oauth.allowed", req.Client.Name, detail) {
		return
	}
	if err := s.store.CreateMCPOAuthGrant(ctx, req.Client, g, store.MCPOAuthSecret{Hash: hash, CodeChallenge: req.Challenge, ExpiresAt: now.Add(mcpCodeLife)}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, mcpConsentResult{RedirectTo: mcpReturnURL(req, issuer, url.Values{"code": {code}})})
}

// --- codes and tokens ------------------------------------------------------

// newMCPSecret returns a new code or token and the hash that is stored.
func newMCPSecret(prefix string) (secret, hash string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand read failed: " + err.Error())
	}
	secret = prefix + base64.RawURLEncoding.EncodeToString(b)
	return secret, auth.HashSessionToken(secret)
}

// mcpForm reads the form a token or revocation request carries. A parameter
// given twice is refused, as in the authorization request.
func mcpForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if err := r.ParseForm(); err != nil {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_request", "the body must be a form")
		return nil, false
	}
	for _, v := range r.PostForm {
		if len(v) > 1 {
			mcpOAuthError(w, http.StatusBadRequest, "invalid_request", "a parameter is given more than once")
			return nil, false
		}
	}
	return r.PostForm, true
}

// handleMCPToken exchanges a code, or a refresh token, for new tokens.
func (s *Server) handleMCPToken(w http.ResponseWriter, r *http.Request, _ string) {
	if s.mcpOAuthBusy(w, "token "+auth.ClientIP(r), mcpTokenCallsPerIP) {
		return
	}
	form, ok := mcpForm(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	kind, given := store.MCPSecretCode, form.Get("code")
	switch form.Get("grant_type") {
	case "authorization_code":
	case "refresh_token":
		kind, given = store.MCPSecretRefresh, form.Get("refresh_token")
	default:
		mcpOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "use authorization_code or refresh_token")
		return
	}
	clientID := form.Get("client_id")
	if given == "" || clientID == "" {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id and the code or refresh token are required")
		return
	}
	client, err := s.store.GetMCPOAuthClient(ctx, clientID)
	if err != nil {
		s.mcpOAuthFailed(w, err)
		return
	}
	if client == nil {
		// Tells a client to register again rather than keep trying.
		mcpOAuthError(w, http.StatusUnauthorized, "invalid_client", "this client is not known here")
		return
	}
	hash := auth.HashSessionToken(given)
	sec, g, err := s.store.FindMCPOAuthSecret(ctx, kind, hash)
	if err != nil {
		s.mcpOAuthFailed(w, err)
		return
	}
	refused := func(why string) { mcpOAuthError(w, http.StatusBadRequest, "invalid_grant", why) }
	const notValid = "the code or refresh token is not valid; sign in again"
	if sec == nil {
		refused(notValid)
		return
	}
	// revoke ends everything the code or token led to: it is in the hands
	// of somebody it was not given to, and which of the two this is cannot
	// be told.
	revoke := func(why string) {
		s.revokeMCPGrant(ctx, g, "server", "warning", why)
		refused(notValid)
	}
	if sec.UsedAt != nil {
		revoke("its " + kindName(kind) + " was used a second time")
		return
	}
	if g.ClientID != clientID {
		refused(notValid)
		return
	}
	if !sec.ExpiresAt.After(time.Now()) {
		refused(notValid)
		return
	}
	// The person may have lost their account or OAuth its switch since.
	// The token stays unspent: both can be put back.
	if _, err := s.auth.TokenContext(ctx, g.ID); err != nil {
		if !errors.Is(err, auth.ErrTokenNotLive) {
			s.mcpOAuthFailed(w, err)
			return
		}
		refused(notValid)
		return
	}
	if res := form.Get("resource"); res != "" && strings.TrimSuffix(res, "/") != g.Resource {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_target", "tokens are issued for "+g.Resource+" only")
		return
	}
	// Spent before the rest is checked: whoever has a code gets one try.
	if first, err := s.store.SpendMCPOAuthSecret(ctx, hash); err != nil {
		s.mcpOAuthFailed(w, err)
		return
	} else if !first {
		revoke("its " + kindName(kind) + " was used a second time")
		return
	}
	if kind == store.MCPSecretCode {
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(sec.CodeChallenge)) != 1 {
			revoke("the code was presented without the right PKCE verifier")
			return
		}
		if form.Get("redirect_uri") != g.RedirectURI {
			revoke("the code was presented with another redirect URI")
			return
		}
	}

	now := time.Now()
	access, accessHash := newMCPSecret(auth.MCPTokenPrefix)
	refresh, refreshHash := newMCPSecret("mstrr_")
	accessEnds, refreshEnds := earlier(now.Add(mcpAccessLife), g.ExpiresAt), earlier(now.Add(mcpRefreshLife), g.ExpiresAt)
	if err := s.store.AddMCPOAuthTokens(ctx, g.ID,
		store.MCPOAuthSecret{Hash: accessHash, Kind: store.MCPSecretAccess, ExpiresAt: accessEnds},
		store.MCPOAuthSecret{Hash: refreshHash, Kind: store.MCPSecretRefresh, ExpiresAt: refreshEnds}); err != nil {
		s.mcpOAuthFailed(w, err)
		return
	}
	if kind == store.MCPSecretCode {
		s.audit(ctx, auditEvent{Action: "mcp_oauth.connected", Actor: g.Username, Target: g.ClientName, Severity: "notice",
			Detail: map[string]any{"grant_id": g.ID, "client_id": g.ClientID, "scope": g.Scope, "ip": auth.ClientIP(r)}})
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSONResponse(w, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": int(accessEnds.Sub(now) / time.Second),
		"refresh_token": refresh, "scope": g.Scope})
}

func kindName(kind string) string {
	if kind == store.MCPSecretRefresh {
		return "refresh token"
	}
	return "code"
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// revokeMCPGrant ends a grant and records it, once.
func (s *Server) revokeMCPGrant(ctx context.Context, g *store.MCPOAuthGrant, actor, severity, why string) {
	ended, err := s.store.RevokeMCPOAuthGrant(ctx, g.ID)
	if err != nil {
		s.logger.Error("revoking an mcp client's access failed", "grant", g.ID, "error", err)
	}
	if ended {
		s.audit(ctx, auditEvent{Action: "mcp_oauth.revoked", Actor: actor, Target: g.ClientName, Severity: severity,
			Detail: map[string]any{"grant_id": g.ID, "client_id": g.ClientID, "user": g.Username, "reason": why}})
	}
}

// handleMCPRevoke lets a client end its own access (RFC 7009). The answer
// is the same whether or not there was a token to end.
func (s *Server) handleMCPRevoke(w http.ResponseWriter, r *http.Request, _ string) {
	if s.mcpOAuthBusy(w, "token "+auth.ClientIP(r), mcpTokenCallsPerIP) {
		return
	}
	form, ok := mcpForm(w, r)
	if !ok {
		return
	}
	if form.Get("token") == "" {
		mcpOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	for _, kind := range []string{store.MCPSecretRefresh, store.MCPSecretAccess} {
		sec, g, err := s.store.FindMCPOAuthSecret(r.Context(), kind, auth.HashSessionToken(form.Get("token")))
		if err != nil {
			s.mcpOAuthFailed(w, err)
			return
		}
		if sec != nil && g.ClientID == form.Get("client_id") {
			s.revokeMCPGrant(r.Context(), g, "mcp:"+g.Username, "notice", "the client disconnected")
		}
	}
	w.WriteHeader(http.StatusOK)
}

// --- management ------------------------------------------------------------

// mcpGrantView is one connected AI client.
type mcpGrantView struct {
	ID string `json:"id"`
	// ClientName is what the client calls itself: its own claim.
	ClientName string `json:"client_name"`
	// ClientHost is the site that publishes the client's metadata
	// document, or empty for a client that registered itself.
	ClientHost   string `json:"client_host"`
	RedirectHost string `json:"redirect_host"`
	Username     string `json:"username"`
	// MayRequest is true when the client may ask for changes and not only
	// read.
	MayRequest bool       `json:"may_request"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

func (s *Server) mcpGrantViews(ctx context.Context, userID string) ([]mcpGrantView, error) {
	grants, err := s.store.ListMCPOAuthGrants(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := []mcpGrantView{}
	for _, g := range grants {
		v := mcpGrantView{ID: g.ID, ClientName: g.ClientName, ClientHost: mcpClientHost(g.ClientID), Username: g.Username,
			MayRequest: slices.Contains(strings.Fields(g.Scope), auth.MCPScopeRequest), CreatedAt: g.CreatedAt, ExpiresAt: g.ExpiresAt, LastUsedAt: g.LastUsedAt}
		if u, err := url.Parse(g.RedirectURI); err == nil {
			v.RedirectHost = u.Host
		}
		out = append(out, v)
	}
	return out, nil
}

// myMCPClientsResponse is what GET /api/me/mcp-clients answers.
type myMCPClientsResponse struct {
	// Enabled is false while an administrator has sign-in from AI clients
	// turned off; the clients listed then cannot connect.
	Enabled bool           `json:"enabled"`
	Clients []mcpGrantView `json:"clients"`
}

func (s *Server) handleListMyMCPClients(w http.ResponseWriter, r *http.Request) {
	u := mcpConsentUser(w, r)
	if u == nil {
		return
	}
	list, err := s.mcpGrantViews(r.Context(), u.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, myMCPClientsResponse{Enabled: s.mcpIssuer(r.Context()) != "", Clients: list})
}

func (s *Server) handleRevokeMyMCPClient(w http.ResponseWriter, r *http.Request) {
	u := mcpConsentUser(w, r)
	if u == nil {
		return
	}
	s.disconnectMCPClient(w, r, u.ID)
}

// disconnectMCPClient ends the grant in the path: ownerID's only, or
// anybody's when that is empty.
func (s *Server) disconnectMCPClient(w http.ResponseWriter, r *http.Request, ownerID string) {
	g, err := s.store.GetMCPOAuthGrant(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if g == nil || (ownerID != "" && g.UserID != ownerID) {
		http.Error(w, "no such connected client", http.StatusNotFound)
		return
	}
	if !s.auditIdentity(w, r, "mcp_oauth.revoked", g.ClientName, map[string]any{"grant_id": g.ID, "client_id": g.ClientID, "user": g.Username}) {
		return
	}
	if _, err := s.store.RevokeMCPOAuthGrant(r.Context(), g.ID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mcpOAuthState is what GET /api/admin/mcp-oauth answers.
type mcpOAuthState struct {
	Enabled bool `json:"enabled"`
	// PublicURL is the address clients are sent to; without one it cannot
	// be turned on.
	PublicURL string         `json:"public_url"`
	Clients   []mcpGrantView `json:"clients"`
}

func (s *Server) handleGetMCPOAuth(w http.ResponseWriter, r *http.Request) {
	on, err := s.store.GetSetting(r.Context(), settingMCPOAuth)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	list, err := s.mcpGrantViews(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	base, _ := s.agentPublicURL(r.Context())
	writeJSONResponse(w, mcpOAuthState{Enabled: on == "true", PublicURL: base, Clients: list})
}

// putMCPOAuthRequest is the body of PUT /api/admin/mcp-oauth.
type putMCPOAuthRequest struct {
	// Enabled lets people connect AI clients by signing in. Turned off,
	// connected clients stop at once; turned on again, those not revoked
	// meanwhile work again.
	Enabled bool `json:"enabled"`
}

func (s *Server) handlePutMCPOAuth(w http.ResponseWriter, r *http.Request) {
	var req putMCPOAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Enabled {
		if _, err := s.agentPublicURL(r.Context()); errors.Is(err, errNoPublicURL) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if !s.auditIdentity(w, r, "mcp_oauth.settings", "Sign-in from AI clients", map[string]any{"enabled": req.Enabled}) {
		return
	}
	if err := s.store.SetSetting(r.Context(), settingMCPOAuth, strconv.FormatBool(req.Enabled), auth.CurrentUser(r.Context()).Username); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.handleGetMCPOAuth(w, r)
}

func (s *Server) handleRevokeMCPClient(w http.ResponseWriter, r *http.Request) {
	s.disconnectMCPClient(w, r, "")
}
