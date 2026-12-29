package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	oauthIssuer   = "https://mustra.example.com"
	oauthRedirect = "https://client.example/callback"
	oauthVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func pkceOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oauthFixture is a whole server, spoken to over HTTP as a browser and as a
// client, with OAuth turned on.
type oauthFixture struct {
	*mcpFixture
	srv    *httptest.Server
	person *store.User
	role   string
	cookie *http.Cookie
}

func newOAuthFixture(t *testing.T, perms ...string) *oauthFixture {
	f := &oauthFixture{mcpFixture: newMCPFixture(t)}
	f.s.trust = &agentTrust{publicURLEnv: oauthIssuer}
	f.s.auth.SetMCPResource(f.s.mcpOAuthResource)
	f.enable(true)
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingMCPOAuth, "false", "test") })
	f.srv = httptest.NewServer(f.s.routes())
	t.Cleanup(f.srv.Close)
	if len(perms) == 0 {
		perms = []string{auth.PermFleetRead, auth.PermDeployManage, auth.PermPatchesManage}
	}
	f.person = f.mcpFixture.user([]string{}...)
	role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("oauth-role-"), "", perms, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.role = role.ID
	t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	if err := f.st.AssignUserRole(f.ctx, f.person.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	f.cookie = f.session(f.person)
	return f
}

func (f *oauthFixture) enable(on bool) {
	f.t.Helper()
	v := "false"
	if on {
		v = "true"
	}
	if err := f.st.SetSetting(f.ctx, settingMCPOAuth, v, "test"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *oauthFixture) session(u *store.User) *http.Cookie {
	f.t.Helper()
	token := idgen.New("sess-")
	if _, err := f.st.CreateSession(f.ctx, auth.HashSessionToken(token), u.ID, time.Hour); err != nil {
		f.t.Fatal(err)
	}
	return &http.Cookie{Name: auth.SessionCookieName(false), Value: token}
}

// do sends a request without following redirects and answers its body.
func (f *oauthFixture) do(method, path string, headers map[string]string, cookie *http.Cookie, body string) (*http.Response, string) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, string(raw)
}

func (f *oauthFixture) register(redirects ...string) string {
	f.t.Helper()
	raw, _ := json.Marshal(map[string]any{"client_name": "Test client", "redirect_uris": redirects, "token_endpoint_auth_method": "none"})
	resp, body := f.do("POST", "/oauth/register", map[string]string{"Content-Type": "application/json"}, nil, string(raw))
	var out struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	if resp.StatusCode != http.StatusCreated || out.ID == "" || out.Secret != "" {
		f.t.Fatalf("register: %d %s", resp.StatusCode, body)
	}
	return out.ID
}

func authorizeQuery(client string, change map[string]string) string {
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {oauthRedirect}, "code_challenge": {pkceOf(oauthVerifier)},
		"code_challenge_method": {"S256"}, "state": {"st&te"}, "resource": {oauthIssuer + "/api/mcp"}, "scope": {"mcp:read"}}
	for k, v := range change {
		if v == "" {
			q.Del(k)
		} else {
			q.Set(k, v)
		}
	}
	return q.Encode()
}

func (f *oauthFixture) consent(query string) (mcpConsent, int, string) {
	f.t.Helper()
	resp, body := f.do("GET", "/api/oauth/authorize?query="+url.QueryEscape(query), nil, f.cookie, "")
	var c mcpConsent
	_ = json.Unmarshal([]byte(body), &c)
	return c, resp.StatusCode, body
}

func (f *oauthFixture) decide(d mcpConsentDecision, headers map[string]string) (string, int, string) {
	f.t.Helper()
	raw, _ := json.Marshal(d)
	h := map[string]string{"Content-Type": "application/json", "Origin": f.srv.URL, "Sec-Fetch-Site": "same-origin"}
	for k, v := range headers {
		h[k] = v
	}
	resp, body := f.do("POST", "/api/oauth/authorize", h, f.cookie, string(raw))
	var out mcpConsentResult
	_ = json.Unmarshal([]byte(body), &out)
	return out.RedirectTo, resp.StatusCode, body
}

// code lets client in as the page would, and answers the code.
func (f *oauthFixture) code(client string, request bool, change map[string]string) string {
	f.t.Helper()
	q := authorizeQuery(client, change)
	c, status, body := f.consent(q)
	if status != 200 || c.Ticket == "" {
		f.t.Fatalf("consent: %d %s", status, body)
	}
	to, status, body := f.decide(mcpConsentDecision{Query: q, Ticket: c.Ticket, Allow: true, Request: request}, nil)
	u, err := url.Parse(to)
	if status != 200 || err != nil || u.Query().Get("code") == "" {
		f.t.Fatalf("decision: %d %s", status, body)
	}
	if u.Query().Get("iss") != oauthIssuer || u.Query().Get("state") != "st&te" {
		f.t.Errorf("answer to the client: %s", to)
	}
	return u.Query().Get("code")
}

type tokenAnswer struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Scope   string `json:"scope"`
	Expires int    `json:"expires_in"`
	Error   string `json:"error"`
}

func (f *oauthFixture) tokens(form map[string]string) (tokenAnswer, int) {
	f.t.Helper()
	v := url.Values{}
	for k, s := range form {
		v.Set(k, s)
	}
	// As a program sends it: no cookie, and an Origin that is not ours.
	resp, body := f.do("POST", "/oauth/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://client.example"}, nil, v.Encode())
	var out tokenAnswer
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		f.t.Fatalf("token answer %d is not JSON: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		f.t.Error("a token answer may be cached")
	}
	return out, resp.StatusCode
}

func codeForm(client, code string) map[string]string {
	return map[string]string{"grant_type": "authorization_code", "client_id": client, "code": code, "redirect_uri": oauthRedirect,
		"code_verifier": oauthVerifier, "resource": oauthIssuer + "/api/mcp"}
}

func refreshForm(client, token string) map[string]string {
	return map[string]string{"grant_type": "refresh_token", "client_id": client, "refresh_token": token}
}

func (f *oauthFixture) connect(client string, request bool) tokenAnswer {
	f.t.Helper()
	out, status := f.tokens(codeForm(client, f.code(client, request, nil)))
	if status != 200 || !strings.HasPrefix(out.Access, auth.MCPTokenPrefix) || out.Refresh == "" {
		f.t.Fatalf("exchange: %d %+v", status, out)
	}
	return out
}

// mcp calls a method with a token and answers the status and body.
func (f *oauthFixture) mcp(token, call string) (*http.Response, string) {
	f.t.Helper()
	return f.do("POST", "/api/mcp", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}, nil, call)
}

const mcpToolsList = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func (f *oauthFixture) wantStatus(what, token string, want int) {
	f.t.Helper()
	if resp, body := f.mcp(token, mcpToolsList); resp.StatusCode != want {
		f.t.Errorf("%s: %d, want %d: %s", what, resp.StatusCode, want, clip(body, 200))
	}
}

// The whole way in: what a client is told when it has no token, where that
// leads, signing in, the page, the exchange, a call, and a refresh.
func TestMCPOAuthFlow(t *testing.T) {
	f := newOAuthFixture(t)
	resp, _ := f.do("POST", "/api/mcp", nil, nil, mcpToolsList)
	if h := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != 401 ||
		h != `Bearer resource_metadata="`+oauthIssuer+`/.well-known/oauth-protected-resource/api/mcp", scope="mcp:read"` {
		t.Errorf("challenge: %d %q", resp.StatusCode, h)
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/api/mcp"} {
		resp, body := f.do("GET", p, nil, nil, "")
		var m struct {
			Resource string
			Servers  []string `json:"authorization_servers"`
			Scopes   []string `json:"scopes_supported"`
		}
		_ = json.Unmarshal([]byte(body), &m)
		if resp.StatusCode != 200 || m.Resource != oauthIssuer+"/api/mcp" || !slices.Equal(m.Servers, []string{oauthIssuer}) || !slices.Equal(m.Scopes, []string{"mcp:read"}) {
			t.Errorf("%s: %d %s", p, resp.StatusCode, body)
		}
	}
	_, body := f.do("GET", "/.well-known/oauth-authorization-server", nil, nil, "")
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	if m["issuer"] != oauthIssuer || m["authorization_endpoint"] != oauthIssuer+"/oauth/authorize" || m["client_id_metadata_document_supported"] != true ||
		m["authorization_response_iss_parameter_supported"] != true || !strings.Contains(body, `"code_challenge_methods_supported":["S256"]`) {
		t.Errorf("server metadata: %s", body)
	}

	client := f.register(oauthRedirect)
	page := "/oauth/authorize?" + authorizeQuery(client, nil)
	resp, _ = f.do("GET", page, nil, nil, "")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login?next="+url.QueryEscape(page) || auth.SafeNext(page) != page {
		t.Errorf("signed out: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = f.do("GET", page, nil, f.cookie, "")
	if resp.StatusCode != 200 || resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("page: %d %v", resp.StatusCode, resp.Header)
	}
	c, _, _ := f.consent(authorizeQuery(client, nil))
	if c.ClientName != "Test client" || c.ClientHost != "" || c.RedirectHost != "client.example" || c.Local || c.Username != f.person.Username || !c.MayRequest || c.AskedRequest {
		t.Errorf("consent: %+v", c)
	}

	tok := f.connect(client, false)
	if tok.Scope != "mcp:read" || tok.Expires < 3500 || tok.Expires > 3600 {
		t.Errorf("tokens: %+v", tok)
	}
	resp, body = f.mcp(tok.Access, mcpToolsList)
	if resp.StatusCode != 200 || !strings.Contains(body, `"list_endpoints"`) || strings.Contains(body, `"name":"request_`) {
		t.Errorf("a read-only client's tools: %d %s", resp.StatusCode, clip(body, 300))
	}
	_, body = f.mcp(tok.Access, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_patch_deployment","arguments":{"agent_ids":["`+f.agent+`"]}}}`)
	if !strings.Contains(body, "let in to read only") || !strings.Contains(body, `"isError":true`) {
		t.Errorf("a read-only client asking for a change: %s", body)
	}
	next, status := f.tokens(refreshForm(client, tok.Refresh))
	if status != 200 || next.Access == tok.Access || next.Refresh == tok.Refresh {
		t.Fatalf("refresh: %d %+v", status, next)
	}
	f.wantStatus("the refreshed token", next.Access, 200)

	// Nothing but hashes in the database, and no secret in the audit log.
	events, err := f.st.ListAuditEvents(f.ctx, "", "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	log, _ := json.Marshal(events)
	for _, secret := range []string{tok.Access, tok.Refresh, next.Access, next.Refresh} {
		if strings.Contains(string(log), secret) {
			t.Error("a token is in the audit log")
		}
		if sec, _, _ := f.st.FindMCPOAuthSecret(f.ctx, store.MCPSecretAccess, secret); sec != nil {
			t.Error("a token is stored as it is")
		}
	}
	for _, action := range []string{"mcp_oauth.client_registered", "mcp_oauth.allowed", "mcp_oauth.connected"} {
		if !slices.ContainsFunc(events, func(e store.AuditEvent) bool { return e.Action == action }) {
			t.Errorf("%s is not in the audit log", action)
		}
	}
}

func TestMCPOAuthAuthorizeRefusals(t *testing.T) {
	f := newOAuthFixture(t)
	client := f.register(oauthRedirect, "http://127.0.0.1/cb", "http://localhost/cb")
	// Shown on the page, and the client is not told.
	for name, change := range map[string]map[string]string{
		"another redirect":              {"redirect_uri": "https://evil.example/callback"},
		"a longer path":                 {"redirect_uri": oauthRedirect + "/x"},
		"an added query":                {"redirect_uri": oauthRedirect + "?x=1"},
		"another port on https":         {"redirect_uri": "https://client.example:8443/callback"},
		"credentials before the host":   {"redirect_uri": "https://client.example@evil.example/callback"},
		"another loopback path":         {"redirect_uri": "http://127.0.0.1:5000/other"},
		"localhost for 127.0.0.1":       {"redirect_uri": "http://[::1]:5000/cb"},
		"no redirect":                   {"redirect_uri": ""},
		"an unknown client":             {"client_id": "mcpc-nope"},
		"no client":                     {"client_id": ""},
		"a metadata address of nothing": {"client_id": "https://client.example"},
		"a metadata address inside":     {"client_id": "https://127.0.0.1/client.json"},
	} {
		if c, status, body := f.consent(authorizeQuery(client, change)); status != 400 || c.Ticket != "" || strings.Contains(body, "evil.example") {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	// Shown on the page, with a way back that says why.
	for name, tc := range map[string]struct {
		change map[string]string
		code   string
	}{
		"no PKCE":           {map[string]string{"code_challenge": ""}, "invalid_request"},
		"no PKCE method":    {map[string]string{"code_challenge_method": ""}, "invalid_request"},
		"plain PKCE":        {map[string]string{"code_challenge_method": "plain"}, "invalid_request"},
		"a short challenge": {map[string]string{"code_challenge": "abc"}, "invalid_request"},
		"implicit":          {map[string]string{"response_type": "token"}, "unsupported_response_type"},
		"another resource":  {map[string]string{"resource": "https://other.example/api/mcp"}, "invalid_target"},
		"the whole API":     {map[string]string{"resource": oauthIssuer + "/api"}, "invalid_target"},
	} {
		c, status, body := f.consent(authorizeQuery(client, tc.change))
		if status != 200 || c.Ticket != "" || c.Problem == "" || !strings.HasPrefix(c.ReturnURL, oauthRedirect+"?error="+tc.code+"&iss=") {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	if _, status, _ := f.consent(authorizeQuery(client, nil) + "&redirect_uri=https%3A%2F%2Fevil.example%2F"); status != 400 {
		t.Errorf("a parameter given twice: %d", status)
	}
	// A program on the person's own computer picks its port.
	for _, u := range []string{"http://127.0.0.1:49152/cb", "http://localhost:3118/cb"} {
		if c, status, body := f.consent(authorizeQuery(client, map[string]string{"redirect_uri": u})); status != 200 || c.Ticket == "" || !c.Local {
			t.Errorf("%s: %d %s", u, status, body)
		}
	}
	if resp, _ := f.do("GET", "/oauth/authorize?"+authorizeQuery(client, map[string]string{"state": strings.Repeat("x", 2048)}), nil, nil, ""); resp.StatusCode != http.StatusRequestURITooLong {
		t.Errorf("a request too long to sign in with: %d", resp.StatusCode)
	}
}

func TestMCPOAuthDecisionRefusals(t *testing.T) {
	f := newOAuthFixture(t)
	client := f.register(oauthRedirect)
	q := authorizeQuery(client, nil)
	c, _, _ := f.consent(q)
	good := mcpConsentDecision{Query: q, Ticket: c.Ticket, Allow: true}

	other := authorizeQuery(client, map[string]string{"state": "other"})
	for name, tc := range map[string]struct {
		d       mcpConsentDecision
		headers map[string]string
		want    int
	}{
		"without the page":         {mcpConsentDecision{Query: q, Allow: true}, nil, 409},
		"another request's ticket": {mcpConsentDecision{Query: other, Ticket: c.Ticket, Allow: true}, nil, 409},
		"an expired ticket": {mcpConsentDecision{Query: q, Allow: true,
			Ticket: mcpConsentTicket(f.person.ID, q, "Test client", time.Now().Add(-time.Minute))}, nil, 409},
		"another person's ticket": {mcpConsentDecision{Query: q, Allow: true,
			Ticket: mcpConsentTicket("usr-other", q, "Test client", time.Now().Add(time.Minute))}, nil, 409},
		"from another site": {good, map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, 403},
		"as a form":         {good, map[string]string{"Content-Type": "text/plain"}, 415},
	} {
		if to, status, body := f.decide(tc.d, tc.headers); status != tc.want || to != "" {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	// An API token, whoever's it is, lets nobody in.
	_, secret := f.token(f.person, false, auth.PermFleetRead)
	raw, _ := json.Marshal(good)
	for _, method := range []string{"GET", "POST"} {
		if resp, _ := f.do(method, "/api/oauth/authorize?query="+url.QueryEscape(q), map[string]string{"Authorization": "Bearer " + secret, "Content-Type": "application/json"}, nil, string(raw)); resp.StatusCode != 403 {
			t.Errorf("%s with an API token: %d", method, resp.StatusCode)
		}
	}
	// Saying no tells the client, and gives it nothing.
	to, status, _ := f.decide(mcpConsentDecision{Query: q, Ticket: c.Ticket}, nil)
	if status != 200 || !strings.Contains(to, "error=access_denied") || strings.Contains(to, "code=") {
		t.Errorf("denied: %d %s", status, to)
	}
	if grants, _ := f.st.ListMCPOAuthGrants(f.ctx, f.person.ID); len(grants) != 0 {
		t.Errorf("grants after refusals: %+v", grants)
	}

	// Somebody who may only read cannot let a client ask for changes.
	reader := newOAuthFixture(t, auth.PermFleetRead)
	client = reader.register(oauthRedirect)
	q = authorizeQuery(client, map[string]string{"scope": "mcp:read mcp:request"})
	c, _, _ = reader.consent(q)
	if c.MayRequest || !c.AskedRequest {
		t.Errorf("a reader's page: %+v", c)
	}
	if _, status, _ := reader.decide(mcpConsentDecision{Query: q, Ticket: c.Ticket, Allow: true, Request: true}, nil); status != 403 {
		t.Errorf("a reader letting a client ask for changes: %d", status)
	}
	// Somebody without any role does not get as far as the page.
	nobody := reader.session(reader.mcpFixture.user([]string{}...))
	if resp, _ := reader.do("GET", "/oauth/authorize?"+q, nil, nobody, ""); resp.StatusCode != 403 {
		t.Errorf("no role: %d", resp.StatusCode)
	}
}

func TestMCPOAuthCodeIsBoundAndSingleUse(t *testing.T) {
	f := newOAuthFixture(t)
	client, other := f.register(oauthRedirect), f.register(oauthRedirect)

	// Using a code again ends what the first use gave.
	code := f.code(client, false, nil)
	tok, status := f.tokens(codeForm(client, code))
	if status != 200 {
		t.Fatalf("exchange: %d %+v", status, tok)
	}
	f.wantStatus("before the code is used again", tok.Access, 200)
	if out, status := f.tokens(codeForm(client, code)); status != 400 || out.Error != "invalid_grant" || out.Access != "" {
		t.Errorf("a code used twice: %d %+v", status, out)
	}
	f.wantStatus("after the code was used again", tok.Access, 401)
	if out, status := f.tokens(refreshForm(client, tok.Refresh)); status != 400 || out.Error != "invalid_grant" {
		t.Errorf("refresh after the code was used again: %d %+v", status, out)
	}

	for name, tc := range map[string]struct {
		change map[string]string
		error  string
	}{
		"no verifier":           {map[string]string{"code_verifier": ""}, "invalid_grant"},
		"another verifier":      {map[string]string{"code_verifier": strings.Repeat("a", 43)}, "invalid_grant"},
		"the challenge itself":  {map[string]string{"code_verifier": pkceOf(oauthVerifier)}, "invalid_grant"},
		"another redirect":      {map[string]string{"redirect_uri": "https://evil.example/"}, "invalid_grant"},
		"no redirect":           {map[string]string{"redirect_uri": ""}, "invalid_grant"},
		"another client":        {map[string]string{"client_id": other}, "invalid_grant"},
		"an unknown client":     {map[string]string{"client_id": "mcpc-nope"}, "invalid_client"},
		"another resource":      {map[string]string{"resource": "https://other.example/api/mcp"}, "invalid_target"},
		"a password":            {map[string]string{"grant_type": "password"}, "unsupported_grant_type"},
		"client credentials":    {map[string]string{"grant_type": "client_credentials"}, "unsupported_grant_type"},
		"a code as a refresh":   {map[string]string{"grant_type": "refresh_token", "refresh_token": "CODE"}, "invalid_grant"},
		"something made up":     {map[string]string{"code": "made-up"}, "invalid_grant"},
		"no code":               {map[string]string{"code": ""}, "invalid_request"},
		"a refresh as the code": {map[string]string{"code": tok.Refresh}, "invalid_grant"},
	} {
		form := codeForm(client, f.code(client, false, nil))
		for k, v := range tc.change {
			if v == "CODE" {
				v = form["code"]
			}
			form[k] = v
		}
		if out, status := f.tokens(form); status < 400 || out.Error != tc.error || out.Access != "" {
			t.Errorf("%s: %d %+v", name, status, out)
		}
	}
	// One wrong guess spends the code.
	code = f.code(client, false, nil)
	bad := codeForm(client, code)
	bad["code_verifier"] = "wrong"
	f.tokens(bad)
	if _, status := f.tokens(codeForm(client, code)); status != 400 {
		t.Errorf("a code after a wrong verifier: %d", status)
	}
	// A code that nobody fetched in time.
	secret, hash := newMCPSecret("")
	g := store.MCPOAuthGrant{ID: idgen.New(auth.MCPGrantPrefix), ClientID: client, UserID: f.person.ID, RedirectURI: oauthRedirect,
		Resource: oauthIssuer + "/api/mcp", Scope: "mcp:read", ExpiresAt: time.Now().Add(time.Hour)}
	if err := f.st.CreateMCPOAuthGrant(f.ctx, store.MCPOAuthClient{ID: client}, g, store.MCPOAuthSecret{Hash: hash, CodeChallenge: pkceOf(oauthVerifier),
		ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if out, status := f.tokens(codeForm(client, secret)); status != 400 || out.Error != "invalid_grant" {
		t.Errorf("an expired code: %d %+v", status, out)
	}
}

// Of many simultaneous exchanges of one code at most one succeeds, and the
// others end what it got.
func TestMCPOAuthCodeRace(t *testing.T) {
	f := newOAuthFixture(t)
	client := f.register(oauthRedirect)
	form := url.Values{}
	for k, v := range codeForm(client, f.code(client, false, nil)) {
		form.Set(k, v)
	}
	type result struct {
		status int
		out    tokenAnswer
	}
	results := make(chan result)
	for range 8 {
		go func() {
			resp, err := http.PostForm(f.srv.URL+"/oauth/token", form)
			if err != nil {
				results <- result{}
				return
			}
			defer resp.Body.Close()
			r := result{status: resp.StatusCode}
			_ = json.NewDecoder(resp.Body).Decode(&r.out)
			results <- r
		}()
	}
	won := 0
	var access string
	for range 8 {
		if r := <-results; r.status == 200 {
			won++
			access = r.out.Access
		}
	}
	if won > 1 {
		t.Fatalf("%d of 8 exchanges of one code succeeded", won)
	}
	if won == 1 {
		f.wantStatus("the token of a code used eight times", access, 401)
	}
}

func TestMCPOAuthRefreshReuseEndsTheGrant(t *testing.T) {
	f := newOAuthFixture(t)
	client, other := f.register(oauthRedirect), f.register(oauthRedirect)
	first := f.connect(client, false)
	if out, status := f.tokens(refreshForm(other, first.Refresh)); status != 400 || out.Error != "invalid_grant" {
		t.Errorf("another client's refresh: %d %+v", status, out)
	}
	second, status := f.tokens(refreshForm(client, first.Refresh))
	if status != 200 {
		t.Fatalf("refresh: %d %+v", status, second)
	}
	if out, status := f.tokens(refreshForm(client, first.Refresh)); status != 400 || out.Error != "invalid_grant" {
		t.Errorf("a rotated refresh token: %d %+v", status, out)
	}
	f.wantStatus("the access token after reuse", second.Access, 401)
	if _, status := f.tokens(refreshForm(client, second.Refresh)); status != 400 {
		t.Errorf("the newest refresh token after reuse: %d", status)
	}
	events, _ := f.st.ListAuditEvents(f.ctx, "mcp_oauth.revoked", "", "", 50)
	if !slices.ContainsFunc(events, func(e store.AuditEvent) bool {
		return strings.Contains(e.Detail, "refresh token was used a second time") && strings.Contains(e.Detail, f.person.Username)
	}) {
		t.Error("the reuse is not in the audit log")
	}
}

// An OAuth token opens the MCP endpoint and no other door.
func TestMCPOAuthTokenWorksForMCPOnly(t *testing.T) {
	f := newOAuthFixture(t)
	if err := f.st.AssignUserRole(f.ctx, f.person.ID, "role-admin"); err != nil {
		t.Logf("no built-in admin role to add: %v", err)
	}
	tok := f.connect(f.register(oauthRedirect), true)
	f.wantStatus("the MCP endpoint", tok.Access, 200)
	for _, route := range []string{"GET /api/agents", "GET /api/me", "GET /api/me/mcp-clients", "GET /api/admin/tokens", "POST /api/admin/tokens", "GET /api/oauth/authorize",
		"POST /api/oauth/authorize", "PUT /api/admin/mcp-oauth", "GET /", "GET /oauth/authorize", "POST /api/patches/deploy", "GET /api/mcp/", "POST /api/mcp/x"} {
		method, path, _ := strings.Cut(route, " ")
		if resp, body := f.do(method, path, map[string]string{"Authorization": "Bearer " + tok.Access}, nil, "{}"); resp.StatusCode != 403 {
			t.Errorf("%s: %d %s", route, resp.StatusCode, clip(body, 100))
		}
	}
	// The other secrets are not access tokens.
	f.wantStatus("a refresh token", tok.Refresh, 401)
	resp, _ := f.mcp(auth.MCPTokenPrefix+"made-up", mcpToolsList)
	if resp.StatusCode != 401 || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Errorf("a made-up token: %d %v", resp.StatusCode, resp.Header)
	}
}

// What the person may do is read again on every call.
func TestMCPOAuthFollowsThePerson(t *testing.T) {
	f := newOAuthFixture(t)
	client := f.register(oauthRedirect)
	tok := f.connect(client, true)
	tools := func() string { _, body := f.mcp(tok.Access, mcpToolsList); return body }
	if b := tools(); !strings.Contains(b, `"name":"request_playbook_run"`) || !strings.Contains(b, `"name":"request_patch_deployment"`) {
		t.Errorf("tools: %s", clip(b, 300))
	}
	setRole := func(perms ...string) {
		t.Helper()
		if err := f.st.RemoveUserRole(f.ctx, f.person.ID, f.role); err != nil {
			t.Fatal(err)
		}
		role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("oauth-role-"), "", perms, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
		if err := f.st.AssignUserRole(f.ctx, f.person.ID, role.ID); err != nil {
			t.Fatal(err)
		}
		f.role = role.ID
	}
	setRole(auth.PermFleetRead, auth.PermPatchesManage)
	if b := tools(); strings.Contains(b, `"name":"request_playbook_run"`) || !strings.Contains(b, `"name":"request_patch_deployment"`) {
		t.Errorf("after losing deploy.manage: %s", clip(b, 300))
	}
	setRole(auth.PermFleetRead, auth.PermSettingsManage)
	if b := tools(); strings.Contains(b, `"name":"request_`) || !strings.Contains(b, "list_endpoints") {
		t.Errorf("after losing patches.manage: %s", clip(b, 300))
	}
	setRole(auth.PermPatchesManage)
	f.wantStatus("after losing fleet.read", tok.Access, 403)
	setRole(auth.PermFleetRead)
	f.wantStatus("after getting it back", tok.Access, 200)

	if _, err := f.st.SetUserActive(f.ctx, f.person.ID, false); err != nil {
		t.Fatal(err)
	}
	f.wantStatus("a disabled person", tok.Access, 401)
	if out, status := f.tokens(refreshForm(client, tok.Refresh)); status != 400 || out.Error != "invalid_grant" {
		t.Errorf("a disabled person's refresh: %d %+v", status, out)
	}
	if _, err := f.st.SetUserActive(f.ctx, f.person.ID, true); err != nil {
		t.Fatal(err)
	}
	f.wantStatus("enabled again", tok.Access, 200)
	if err := f.st.DeleteUser(f.ctx, f.person.ID); err != nil {
		t.Fatal(err)
	}
	f.wantStatus("a deleted person", tok.Access, 401)
}

func TestMCPOAuthSwitchAndRevocation(t *testing.T) {
	f := newOAuthFixture(t)
	client := f.register(oauthRedirect)
	tok := f.connect(client, false)

	// Off: as if none of it were there, for old tokens too.
	f.enable(false)
	f.wantStatus("while off", tok.Access, 401)
	resp, _ := f.mcp("", mcpToolsList)
	if resp.Header.Get("WWW-Authenticate") != "" {
		t.Error("a challenge while off")
	}
	for _, r := range []string{"GET /.well-known/oauth-protected-resource", "GET /.well-known/oauth-authorization-server", "POST /oauth/register", "POST /oauth/token", "POST /oauth/revoke",
		"GET /oauth/authorize", "GET /api/oauth/authorize"} {
		method, path, _ := strings.Cut(r, " ")
		if resp, _ := f.do(method, path, nil, f.cookie, ""); resp.StatusCode != 404 {
			t.Errorf("%s while off: %d", r, resp.StatusCode)
		}
	}
	_, secret := f.token(f.person, true, auth.PermFleetRead)
	f.wantStatus("an ordinary token while off", secret, 200)
	f.enable(true)
	f.wantStatus("on again", tok.Access, 200)
	f.wantStatus("an ordinary token while on", secret, 200)

	// Another public URL is another audience.
	f.s.trust.publicURLEnv = "https://moved.example.com"
	f.wantStatus("after the server moved", tok.Access, 401)
	f.s.trust.publicURLEnv = oauthIssuer

	// People see and end their own only.
	origin := map[string]string{"Origin": f.srv.URL}
	mine := func(c *http.Cookie) []mcpGrantView {
		_, body := f.do("GET", "/api/me/mcp-clients", nil, c, "")
		var out myMCPClientsResponse
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(body)
		}
		return out.Clients
	}
	list := mine(f.cookie)
	if len(list) != 1 || list[0].ClientName != "Test client" || list[0].MayRequest || list[0].LastUsedAt == nil {
		t.Fatalf("own clients: %+v", list)
	}
	stranger := f.session(f.approver)
	if got := mine(stranger); len(got) != 0 {
		t.Errorf("somebody else's list: %+v", got)
	}
	path := "/api/me/mcp-clients/" + list[0].ID
	if resp, _ := f.do("DELETE", path, origin, stranger, ""); resp.StatusCode != 404 {
		t.Errorf("ending somebody else's: %d", resp.StatusCode)
	}
	if resp, _ := f.do("DELETE", "/api/admin/mcp-oauth/clients/"+list[0].ID, origin, stranger, ""); resp.StatusCode != 403 {
		t.Errorf("ending it as an administrator would: %d", resp.StatusCode)
	}
	f.wantStatus("after strangers tried", tok.Access, 200)
	if resp, _ := f.do("DELETE", path, origin, f.cookie, ""); resp.StatusCode != 204 {
		t.Errorf("ending one's own: %d", resp.StatusCode)
	}
	f.wantStatus("after its person ended it", tok.Access, 401)

	// An administrator's list and switch.
	admin := f.session(f.mcpFixture.user(auth.PermSettingsManage))
	tok = f.connect(client, false)
	_, body := f.do("GET", "/api/admin/mcp-oauth", nil, admin, "")
	var st mcpOAuthState
	_ = json.Unmarshal([]byte(body), &st)
	i := slices.IndexFunc(st.Clients, func(c mcpGrantView) bool { return c.Username == f.person.Username })
	if !st.Enabled || st.PublicURL != oauthIssuer || i < 0 {
		t.Fatalf("administrator's list: %s", body)
	}
	if resp, _ := f.do("DELETE", "/api/admin/mcp-oauth/clients/"+st.Clients[i].ID, origin, admin, ""); resp.StatusCode != 204 {
		t.Errorf("administrator ending it: %d", resp.StatusCode)
	}
	f.wantStatus("after an administrator ended it", tok.Access, 401)
	f.s.trust.publicURLEnv = ""
	if stored, _ := f.st.GetSetting(f.ctx, settingAgentPublicURL); stored == "" {
		if resp, _ := f.do("PUT", "/api/admin/mcp-oauth", map[string]string{"Origin": f.srv.URL}, admin, `{"enabled":true}`); resp.StatusCode != 409 {
			t.Errorf("turning it on without a public URL: %d", resp.StatusCode)
		}
	}
	f.s.trust.publicURLEnv = oauthIssuer

	// The client's own goodbye. Whose token it is has to be known.
	tok = f.connect(client, false)
	revoke := func(id string) {
		form := url.Values{"token": {tok.Refresh}, "client_id": {id}}
		if resp, _ := f.do("POST", "/oauth/revoke", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, nil, form.Encode()); resp.StatusCode != 200 {
			t.Errorf("revoke: %d", resp.StatusCode)
		}
	}
	revoke("mcpc-other")
	f.wantStatus("another client revoking", tok.Access, 200)
	revoke(client)
	f.wantStatus("after the client revoked", tok.Access, 401)
}

func TestMCPOAuthRegistration(t *testing.T) {
	f := newOAuthFixture(t)
	post := func(body string) (int, string) {
		resp, answer := f.do("POST", "/oauth/register", map[string]string{"Content-Type": "application/json"}, nil, body)
		return resp.StatusCode, answer
	}
	for name, body := range map[string]string{
		"nothing":        `{}`,
		"not JSON":       `x`,
		"plain http":     `{"redirect_uris":["http://client.example/cb"]}`,
		"an app scheme":  `{"redirect_uris":["cursor://oauth/callback"]}`,
		"javascript":     `{"redirect_uris":["javascript:alert(1)"]}`,
		"a fragment":     `{"redirect_uris":["https://client.example/#x"]}`,
		"credentials":    `{"redirect_uris":["https://bank.example@client.example/"]}`,
		"look-alikes":    `{"redirect_uris":["https://clіent.example/"]}`,
		"one bad of two": `{"redirect_uris":["https://client.example/","data:text/html,x"]}`,
		"other grants":   `{"redirect_uris":["https://client.example/"],"grant_types":["client_credentials"]}`,
	} {
		if status, answer := post(body); status != 400 || !strings.Contains(answer, `"error":"invalid_`) {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}
	limited := false
	for range mcpRegistersPerIP + 5 {
		status, _ := post(`{"redirect_uris":["https://client.example/"]}`)
		limited = limited || status == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("registration has no limit")
	}
	if got := mcpClientName("  mustra\u202e \n<b>\u200badmin\u0000  "); got != "mustra <b>admin" {
		t.Errorf("name %q", got)
	}

	// Unused clients make room and are removed; one with a grant stays.
	used := store.MCPOAuthClient{ID: idgen.New("mcpc-"), Name: "used", RedirectURIs: []string{oauthRedirect}}
	if err := f.st.RegisterMCPOAuthClient(f.ctx, used, 1000); err != nil {
		t.Fatal(err)
	}
	f.connect(used.ID, false)
	var last string
	for range 4 {
		last = idgen.New("mcpc-")
		if err := f.st.RegisterMCPOAuthClient(f.ctx, store.MCPOAuthClient{ID: last, RedirectURIs: []string{oauthRedirect}}, 1); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(id string) bool { c, _ := f.st.GetMCPOAuthClient(f.ctx, id); return c != nil }
	if !exists(used.ID) || !exists(last) {
		t.Error("the wrong clients made room")
	}
	if _, err := f.st.PruneMCPOAuth(f.ctx, time.Now().Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !exists(used.ID) || exists(last) {
		t.Errorf("after a day: used %v, unused %v", exists(used.ID), exists(last))
	}
}

// A client described by a document at its own address.
func TestMCPOAuthClientMetadataDocument(t *testing.T) {
	f := newOAuthFixture(t)
	const id = "https://client.example/oauth/client.json"
	doc := map[string]any{"client_id": id, "client_name": "Published", "redirect_uris": []string{oauthRedirect}, "token_endpoint_auth_method": "none"}
	var fetched int
	status, contentType, pad := 200, "application/json", ""
	f.s.mcpMetadata.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetched++
		raw, _ := json.Marshal(doc)
		if r.URL.String() != id {
			t.Errorf("fetched %s", r.URL)
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {contentType}, "Location": {"https://127.0.0.1/"}},
			Body: io.NopCloser(bytes.NewReader(append(raw, pad...))), Request: r}, nil
	})}
	q := authorizeQuery(id, nil)
	refused := func(name string) {
		t.Helper()
		if c, got, body := f.consent(q); got != 400 || c.Ticket != "" {
			t.Errorf("%s: %d %s", name, got, body)
		}
	}
	for name, change := range map[string]map[string]any{
		"another client's document": {"client_id": "https://client.example/other.json"},
		"no name":                   {"client_name": " "},
		"no redirects":              {"redirect_uris": []string{}},
		"a bad redirect":            {"redirect_uris": []string{"http://client.example/"}},
		"a secret":                  {"client_secret": "x"},
		"a shared secret":           {"token_endpoint_auth_method": "client_secret_basic"},
	} {
		saved := map[string]any{}
		for k, v := range change {
			saved[k] = doc[k]
			doc[k] = v
		}
		refused(name)
		for k, v := range saved {
			if v == nil {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
	}
	status = 302
	refused("a redirect")
	status, contentType = 200, "text/html"
	refused("not JSON")
	contentType, pad = "application/json", strings.Repeat(" ", mcpMetadataMaxBytes)
	refused("too large")
	pad = ""
	if fetched != 9 {
		t.Errorf("%d fetches: a refused document must not be kept", fetched)
	}
	c, got, body := f.consent(q)
	if got != 200 || c.ClientName != "Published" || c.ClientHost != "client.example" {
		t.Fatalf("consent: %d %s", got, body)
	}
	doc["client_name"] = "Changed"
	tok := f.connect(id, false)
	f.wantStatus("a published client", tok.Access, 200)
	if fetched != 10 {
		t.Errorf("%d fetches, want the good document kept", fetched)
	}
	// Signing is optional for those who say they can do without.
	f.s.mcpMetadata.clients = nil
	doc["token_endpoint_auth_method"], doc["token_endpoint_auth_methods_supported"] = "private_key_jwt", []string{"none", "private_key_jwt"}
	if _, got, body := f.consent(q); got != 200 {
		t.Errorf("a client that can do without signing: %d %s", got, body)
	}
	for _, bad := range []string{"https://client.example", "https://client.example/", "https://client.example/a/../b", "https://client.example/a#b", "https://u@client.example/a", "http://client.example/a"} {
		if mcpMetadataURL(bad) {
			t.Errorf("%s taken for a metadata address", bad)
		}
	}
	for id, want := range map[string]bool{
		"https://client.example/oauth/client.json": true, "https://client.example:8443/a?b=c": true, "https://xn--bcher-kva.example/a": true,
		"https://127.0.0.1/a": false, "https://[::1]/a": false, "https://0x7f.1/a": false, "https://2130706433/a": false,
		"https://localhost/a": false, "https://server/a": false, "https://client.example\\@evil.example/a": false, "https://client.example/a\nb": false,
	} {
		if mcpMetadataPattern.MatchString(id) != want {
			t.Errorf("%q fetched: want %v", id, want)
		}
	}
	for v, want := range map[string]time.Duration{"": 5 * time.Minute, "max-age=10": 5 * time.Minute, "public, max-age=3600": time.Hour, "max-age=999999": 24 * time.Hour, "max-age=99999999999999": 5 * time.Minute} {
		if got := mcpMetadataKeep(v); got != want {
			t.Errorf("kept %v for %q", got, v)
		}
	}
}

// A change an OAuth client asks for is filed in the person's name, cannot be
// approved by them, and runs as the client or not at all.
func TestMCPOAuthRequestIsFiledForThePerson(t *testing.T) {
	f := newOAuthFixture(t)
	tok := f.connect(f.register(oauthRedirect), true)
	_, body := f.mcp(tok.Access, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_patch_deployment","arguments":{"agent_ids":["`+f.agent+`"],"packages":["openssl"]}}}`)
	var req *store.ApprovalRequest
	for _, p := range f.pending() {
		if p.RequesterID == f.person.ID {
			req = &p
		}
	}
	if req == nil {
		t.Fatalf("nothing filed: %s", body)
	}
	if req.RequestedBy != "mcp:"+f.person.Username || !strings.HasPrefix(req.TokenID, auth.MCPGrantPrefix) {
		t.Errorf("filed as %+v", req)
	}
	if !ownApproval(auth.WithUser(f.ctx, f.person), *req) || ownApproval(auth.WithUser(f.ctx, f.approver), *req) {
		t.Error("whose request it is, is wrong")
	}
	ctx, err := f.s.auth.TokenContext(f.ctx, req.TokenID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.s.auth.HasPermission(ctx, auth.CurrentUser(ctx), auth.PermSettingsManage); ok || callerIsAdmin(ctx) {
		t.Error("the replay has more than the grant")
	}
	if _, err := f.st.RevokeMCPOAuthGrant(f.ctx, req.TokenID); err != nil {
		t.Fatal(err)
	}
	f.s.runApproved(f.ctx, *req)
	if after, _ := f.st.GetApprovalRequest(f.ctx, req.ID); after == nil || !strings.Contains(after.Outcome+after.State, "failed") {
		t.Errorf("a revoked client's request: %+v", after)
	}
}
