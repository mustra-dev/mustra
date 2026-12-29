package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Vertex AI: Google's and Anthropic's models in a Google Cloud project,
// called as a service account. Its key signs a short statement that Google
// exchanges for an access token of an hour (RFC 7523); only that token goes
// with a request.

const (
	googleTokenURL = "https://oauth2.googleapis.com/token"
	googleScope    = "https://www.googleapis.com/auth/cloud-platform"
	// vertexAnthropicVersion stands in the body where Anthropic's own API
	// has it in a header.
	vertexAnthropicVersion = "vertex-2023-10-16"
	googleKeyMaxBytes      = 16 << 10
)

// googleServiceAccount is what a Vertex AI connection's sealed key holds:
// the parts of a service-account key file that are used, and nothing else
// the file said.
type googleServiceAccount struct {
	ClientEmail  string `json:"client_email"`
	PrivateKeyID string `json:"private_key_id"`
	PrivateKey   string `json:"private_key"`
	ProjectID    string `json:"project_id"`

	key *rsa.PrivateKey
}

var (
	googleAccountEmail = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,100}@[a-z0-9.-]{1,120}\.gserviceaccount\.com$`)
	googleProject      = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]{2,98}[a-z0-9]$`)
	googleKeyID        = regexp.MustCompile(`^[A-Za-z0-9_-]{0,128}$`)
	vertexLocation     = regexp.MustCompile(`^(global|us|eu|[a-z]+-[a-z]+[0-9]{1,2})$`)
	vertexModel        = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,62}/)?[A-Za-z0-9][A-Za-z0-9._@-]{0,199}$`)
)

// parseGoogleKeyFile reads a pasted service-account key. The file names the
// address its statements are to be sent to; whoever made the file chose that,
// so one that is not Google's is refused, and the constant above is used
// whatever it says.
func parseGoogleKeyFile(raw string) (*googleServiceAccount, error) {
	if len(raw) > googleKeyMaxBytes {
		return nil, errors.New("that is too large to be a service-account key")
	}
	var f struct {
		googleServiceAccount
		Type           string `json:"type"`
		TokenURI       string `json:"token_uri"`
		UniverseDomain string `json:"universe_domain"`
	}
	if json.Unmarshal([]byte(raw), &f) != nil || f.Type != "service_account" {
		return nil, errors.New("paste the whole JSON key file of a service account (its type is service_account)")
	}
	// The second is what files made years ago have.
	if f.TokenURI != googleTokenURL && f.TokenURI != "https://accounts.google.com/o/oauth2/token" {
		return nil, errors.New("this key's token_uri is not Google's, so it was not stored: a genuine key has " + googleTokenURL)
	}
	if f.UniverseDomain != "" && f.UniverseDomain != "googleapis.com" {
		return nil, errors.New("only keys for googleapis.com are supported")
	}
	a := f.googleServiceAccount
	if err := a.load(); err != nil {
		return nil, err
	}
	return &a, nil
}

// load checks the fields and reads the private key. Its errors never quote
// what was read.
func (a *googleServiceAccount) load() error {
	if !googleAccountEmail.MatchString(a.ClientEmail) || !googleKeyID.MatchString(a.PrivateKeyID) ||
		(a.ProjectID != "" && !googleProject.MatchString(a.ProjectID)) {
		return errors.New("this is not a service account's key: its client_email, private_key_id or project_id is not valid")
	}
	block, _ := pem.Decode([]byte(a.PrivateKey))
	if block == nil {
		return errors.New("the key file has no readable private_key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return errors.New("the key file's private_key is not an RSA key of 2048 bits or more")
	}
	a.key = key
	return nil
}

func parseGoogleAccount(raw string) (*googleServiceAccount, error) {
	var a googleServiceAccount
	if json.Unmarshal([]byte(raw), &a) != nil || a.load() != nil {
		return nil, errors.New("the stored service-account key cannot be read; enter it again")
	}
	return &a, nil
}

// assertion is the signed statement exchanged for an access token.
func (a *googleServiceAccount) assertion(now time.Time) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if a.PrivateKeyID != "" {
		header["kid"] = a.PrivateKeyID
	}
	h, _ := json.Marshal(header)
	claims, _ := json.Marshal(map[string]any{"iss": a.ClientEmail, "scope": googleScope, "aud": googleTokenURL,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("signing with the service-account key failed")
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// googleTokens keeps access tokens for as long as they last: an answer can
// take eight calls to the model.
type googleTokens struct {
	mu     sync.Mutex
	tokens map[string]googleToken
}

type googleToken struct {
	value string
	until time.Time
}

func (t *googleTokens) get(key string, now time.Time) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.tokens[key]; ok && now.Before(e.until) {
		return e.value
	}
	return ""
}

// put stores a token; an empty value forgets it.
func (t *googleTokens) put(key, value string, now, until time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, e := range t.tokens {
		if !now.Before(e.until) {
			delete(t.tokens, k)
		}
	}
	if t.tokens == nil {
		t.tokens = map[string]googleToken{}
	}
	delete(t.tokens, key)
	if value != "" {
		t.tokens[key] = googleToken{value, until}
	}
}

// googleTokenKey names the service-account key a cached token came from, by
// its public half, so replacing the key does not leave the old one's in use.
func (c *aiClient) googleTokenKey() string {
	if c.google == nil {
		return "the server's own"
	}
	return c.google.ClientEmail + "\n" + c.google.key.N.Text(62)
}

// googleAccessToken is an access token for the connection's service account.
func (c *aiClient) googleAccessToken(ctx context.Context) (string, error) {
	now := time.Now()
	if c.google == nil && c.identity == nil {
		return "", errors.New("the connection has no service-account key")
	}
	cacheKey := c.googleTokenKey()
	if c.tokenCache != nil {
		if t := c.tokenCache.get(cacheKey, now); t != "" {
			c.secrets = append(c.secrets, t)
			return t, nil
		}
	}
	if c.google == nil {
		access, err := c.identity.googleAccess(ctx, c.http)
		if err != nil {
			return "", err
		}
		if access.account == nil {
			c.secrets = append(c.secrets, access.token)
			if c.tokenCache != nil {
				c.tokenCache.put(cacheKey, access.token, now, access.until.Add(-identityEarly))
			}
			return access.token, nil
		}
		c.google = access.account
		c.secrets = append(c.secrets, c.google.PrivateKey)
		return c.googleAccessToken(ctx)
	}
	jwt, err := c.google.assertion(now)
	if err != nil {
		return "", err
	}
	c.secrets = append(c.secrets, jwt)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, googleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", errors.New(c.scrub("could not reach Google to sign in the service account: " + err.Error()))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", c.readError(err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		why := firstNonEmpty(strings.TrimSpace(out.Error+" "+out.Description), http.StatusText(resp.StatusCode))
		return "", errors.New("Google did not sign in the service account: " + clip(c.scrub(why), 300))
	}
	c.secrets = append(c.secrets, out.AccessToken)
	if c.tokenCache != nil {
		// A few minutes early, so a token does not run out on its way.
		keep := time.Duration(min(max(out.ExpiresIn, 0), 3600))*time.Second - 5*time.Minute
		c.tokenCache.put(cacheKey, out.AccessToken, now, now.Add(keep))
	}
	return out.AccessToken, nil
}

// vertexHost is Google's own endpoint for a location.
func vertexHost(location string) string {
	switch location {
	case "global":
		return "https://aiplatform.googleapis.com"
	case "us", "eu":
		return "https://aiplatform." + location + ".rep.googleapis.com"
	}
	return "https://" + location + "-aiplatform.googleapis.com"
}

// vertexTarget is a model's address up to its method, with the headers a
// call needs. Claude models are Anthropic's there, a model written with its
// publisher (mistralai/…) is that one's, and every other is taken to be
// Google's.
func (c *aiClient) vertexTarget(ctx context.Context) (target string, headers map[string]string, err error) {
	if !vertexLocation.MatchString(c.region) || !googleProject.MatchString(c.project) || !vertexModel.MatchString(c.model) {
		return "", nil, errors.New("the connection's project, location or model is not valid")
	}
	token, err := c.googleAccessToken(ctx)
	if err != nil {
		return "", nil, err
	}
	headers = map[string]string{"Authorization": "Bearer " + token}
	base := vertexHost(c.region) + "/v1/projects/" + url.PathEscape(c.project) + "/locations/" + c.region
	publisher, model, named := strings.Cut(c.model, "/")
	switch {
	case named && publisher != vertexMistral:
		return base + "/endpoints/openapi/chat/completions", headers, nil
	case c.vertexClaude():
		publisher, model = "anthropic", c.model
	case !named:
		publisher, model = "google", c.model
	}
	return base + "/publishers/" + publisher + "/models/" + url.PathEscape(model), headers, nil
}

// vertexMistral is the one publisher besides Google and Anthropic whose
// models are not called at the shared Chat Completions address. They speak
// the same format at their own.
const vertexMistral = "mistralai"

// vertexOpenAI reports whether the model speaks OpenAI's format: Llama,
// DeepSeek, Qwen, gpt-oss and the others named with their publisher.
func (c *aiClient) vertexOpenAI() bool {
	return c.provider == aiVertex && strings.Contains(c.model, "/")
}

func (c *aiClient) vertexClaude() bool {
	return c.provider == aiVertex && strings.HasPrefix(c.model, "claude-")
}
