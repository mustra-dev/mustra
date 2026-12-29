package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const awsWorkingLease = `{"Code":"Success","AccessKeyId":"ASIAEXAMPLEEXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY","Token":"dG9rZW4=","Expiration":%q}`

func testFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// standInIdentity plays the metadata services (local) and the clouds' sign-in
// addresses (public).
func standInIdentity(t *testing.T, env map[string]string, local, public func(r *http.Request, body string) (int, string)) (*cloudIdentity, *http.Client, *cloudStandIn) {
	stand := func(f func(*http.Request, string) (int, string)) *cloudStandIn {
		return &cloudStandIn{t: t, answer: func(_ int, r *http.Request, body string) (int, string, []byte) {
			if f == nil {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
				return 500, "", nil
			}
			status, answer := f(r, body)
			return status, "application/json", []byte(answer)
		}}
	}
	l, p := stand(local), stand(public)
	return &cloudIdentity{getenv: func(k string) string { return env[k] }, local: l.client()}, p.client(), l
}

func TestAWSServerIdentity(t *testing.T) {
	soon := func(d time.Duration) string {
		return fmt.Sprintf(awsWorkingLease, time.Now().Add(d).UTC().Format(time.RFC3339))
	}
	imds := func(lease string) func(*http.Request, string) (int, string) {
		return func(r *http.Request, _ string) (int, string) {
			switch {
			case r.Method == "PUT" && r.URL.String() == "http://169.254.169.254/latest/api/token" && r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "":
				return 200, "session"
			case r.Header.Get("X-aws-ec2-metadata-token") != "session":
				return 401, ""
			case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
				return 200, "mustra-role"
			case r.URL.Path == "/latest/meta-data/iam/security-credentials/mustra-role":
				return 200, lease
			}
			return 404, ""
		}
	}
	container := func(want string) func(*http.Request, string) (int, string) {
		return func(r *http.Request, _ string) (int, string) {
			if r.URL.String() != want || r.Header.Get("Authorization") != "pod-token" {
				t.Errorf("container request %s %v", r.URL, r.Header)
			}
			return 200, soon(time.Hour)
		}
	}
	web := map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": testFile(t, "oidc-token\n"), "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/mustra"}
	sts := func(status int, answer string) func(*http.Request, string) (int, string) {
		return func(r *http.Request, body string) (int, string) {
			form, _ := url.ParseQuery(body)
			if r.URL.String() != "https://sts.eu-west-1.amazonaws.com/" || form.Get("WebIdentityToken") != "oidc-token" || form.Get("RoleArn") != web["AWS_ROLE_ARN"] || form.Get("Action") != "AssumeRoleWithWebIdentity" {
				t.Errorf("STS request %s %v", r.URL, form)
			}
			return status, answer
		}
	}
	for name, c := range map[string]struct {
		env           map[string]string
		local, public func(*http.Request, string) (int, string)
		wrong         string
	}{
		"variables":          {env: map[string]string{"AWS_ACCESS_KEY_ID": "ASIAEXAMPLEEXAMPLE", "AWS_SECRET_ACCESS_KEY": testAWS.SecretAccessKey}},
		"half the variables": {env: map[string]string{"AWS_ACCESS_KEY_ID": "ASIAEXAMPLEEXAMPLE"}, wrong: "not valid"},
		"instance role":      {local: imds(soon(time.Hour))},
		"no role": {local: func(r *http.Request, _ string) (int, string) {
			return map[bool]int{true: 200, false: 404}[r.Method == "PUT"], "x"
		}, wrong: "no IAM role"},
		"IMDS refuses":         {local: func(*http.Request, string) (int, string) { return 403, "" }, wrong: "hop limit"},
		"IMDS turned off":      {env: map[string]string{"AWS_EC2_METADATA_DISABLED": "true"}, wrong: "no AWS identity"},
		"no credentials in it": {local: imds(`{"Code":"Failed"}`), wrong: "holds no credentials"},
		"ECS":                  {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/x", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "pod-token"}, local: container("http://169.254.170.2/v2/credentials/x")},
		"EKS Pod Identity": {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": testFile(t, "pod-token\n")},
			local: container("http://169.254.170.23/v1/credentials")},
		"a container address elsewhere": {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://10.0.0.9/x"}, wrong: "neither https nor"},
		"a relative address elsewhere":  {env: map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": ".evil.example/x"}, wrong: "not valid"},
		"web identity": {env: web, public: sts(200, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLEEXAMPLE</AccessKeyId><SecretAccessKey>`+
			testAWS.SecretAccessKey+`</SecretAccessKey><SessionToken>dG9rZW4=</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)},
		"web identity refused":        {env: web, public: sts(403, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not with oidc-token</Message></Error></ErrorResponse>`), wrong: "AccessDenied: Not with [token]"},
		"web identity without a role": {env: map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": web["AWS_WEB_IDENTITY_TOKEN_FILE"]}, wrong: "AWS_ROLE_ARN"},
	} {
		t.Run(name, func(t *testing.T) {
			id, public, _ := standInIdentity(t, c.env, c.local, c.public)
			got, err := id.awsCredentials(context.Background(), public, "eu-west-1")
			if c.wrong != "" {
				if err == nil || !strings.Contains(err.Error(), c.wrong) {
					t.Errorf("%v, want %q", err, c.wrong)
				}
				return
			}
			if err != nil || got.AccessKeyID != "ASIAEXAMPLEEXAMPLE" || got.SecretAccessKey != testAWS.SecretAccessKey {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}

	// Kept while they last, and asked for again before they end.
	for lasts, requests := range map[time.Duration]int{time.Hour: 3, 2 * time.Minute: 6} {
		id, public, local := standInIdentity(t, nil, imds(soon(lasts)), nil)
		for range 2 {
			if _, err := id.awsCredentials(context.Background(), public, "eu-west-1"); err != nil {
				t.Fatal(err)
			}
		}
		if len(local.reqs) != requests {
			t.Errorf("credentials for %v: %d requests, want %d", lasts, len(local.reqs), requests)
		}
	}
}

func TestGoogleServerIdentity(t *testing.T) {
	const impersonate = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/mustra@example-project.iam.gserviceaccount.com:generateAccessToken"
	federation := func(source, impersonation, tokenURL string) map[string]string {
		return map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": testFile(t, fmt.Sprintf(`{"type":"external_account","audience":"//iam.googleapis.com/x","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"service_account_impersonation_url":%q,"credential_source":%s}`,
			tokenURL, impersonation, source))}
	}
	fromFile := fmt.Sprintf(`{"file":%q,"format":{"type":"json","subject_token_field_name":"id"}}`, testFile(t, `{"id":"own-token"}`))
	exchange := func(r *http.Request, body string) (int, string) {
		form, _ := url.ParseQuery(body)
		switch r.URL.String() {
		case googleExchangeURL:
			if form.Get("subject_token") != "own-token" || form.Get("audience") != "//iam.googleapis.com/x" || form.Get("scope") != googleScope {
				t.Errorf("exchange %v", form)
			}
			return 200, `{"access_token":"federated","expires_in":3600}`
		case impersonate:
			if r.Header.Get("Authorization") != "Bearer federated" || !strings.Contains(body, googleScope) {
				t.Errorf("impersonation %v %s", r.Header, body)
			}
			return 200, `{"accessToken":"as-account","expireTime":"2099-01-01T00:00:00Z"}`
		}
		t.Errorf("unexpected %s", r.URL)
		return 500, ""
	}
	for name, c := range map[string]struct {
		env           map[string]string
		local, public func(*http.Request, string) (int, string)
		token, wrong  string
	}{
		"federation":               {env: federation(fromFile, "", googleExchangeURL), public: exchange, token: "federated"},
		"federation as an account": {env: federation(fromFile, impersonate, googleExchangeURL), public: exchange, token: "as-account"},
		"federation from an address": {env: federation(`{"url":"http://169.254.169.254/token","headers":{"Metadata":"true"}}`, "", googleExchangeURL), public: exchange, token: "federated",
			local: func(r *http.Request, _ string) (int, string) {
				if r.Header.Get("Metadata") != "true" {
					t.Errorf("headers %v", r.Header)
				}
				return 200, "own-token"
			}},
		"a program":              {env: federation(`{"executable":{"command":"/bin/x"}}`, "", googleExchangeURL), wrong: "only a credential_source"},
		"exchanged elsewhere":    {env: federation(fromFile, "", "https://evil.example/token"), wrong: "not Google's"},
		"impersonated elsewhere": {env: federation(fromFile, "https://evil.example/", googleExchangeURL), wrong: "not Google's"},
		"refused": {env: federation(fromFile, "", googleExchangeURL), public: func(*http.Request, string) (int, string) {
			return 400, `{"error":"invalid_grant","error_description":"own-token is bad"}`
		}, wrong: "invalid_grant [token] is bad"},
		"a developer's sign-in":    {env: map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": testFile(t, `{"type":"authorized_user"}`)}, wrong: "must be"},
		"another cloud's metadata": {local: func(*http.Request, string) (int, string) { return 200, `{"access_token":"x","expires_in":3600}` }, wrong: "not Google's"},
	} {
		t.Run(name, func(t *testing.T) {
			id, public, _ := standInIdentity(t, c.env, c.local, c.public)
			got, err := id.googleAccess(context.Background(), public)
			if c.wrong != "" {
				if err == nil || !strings.Contains(err.Error(), c.wrong) {
					t.Errorf("%v, want %q", err, c.wrong)
				}
				return
			}
			if err != nil || got.token != c.token || time.Until(got.until) < 50*time.Minute {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
}

// The metadata server's token is sent with a question, once fetched for all
// the calls it takes, and the key file's account signs in as a stored one's.
func TestVertexWithTheServersIdentity(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Path != "/computeMetadata/v1/instance/service-accounts/default/token" {
			t.Errorf("metadata request %s %v", r.URL, r.Header)
		}
		w.Header().Set("Metadata-Flavor", "Google")
		fmt.Fprintf(w, `{"access_token":%q,"expires_in":3000}`, testGoogleToken)
	}))
	defer srv.Close()
	for name, env := range map[string]map[string]string{
		"metadata": {"GCE_METADATA_HOST": strings.TrimPrefix(srv.URL, "http://")},
		"key file": {"GOOGLE_APPLICATION_CREDENTIALS": testFile(t, testGoogleKey(nil))},
	} {
		t.Run(name, func(t *testing.T) {
			si := &cloudStandIn{t: t, answer: func(_ int, r *http.Request, body string) (int, string, []byte) {
				if r.URL.String() == googleTokenURL {
					return 200, "application/json", googleSignIn(t, r, body)
				}
				if r.Header.Get("Authorization") != "Bearer "+testGoogleToken {
					t.Errorf("sent %v", r.Header)
				}
				return 401, "application/json", []byte(`{"error":{"message":"no ` + testGoogleToken + `"}}`)
			}}
			c := vertexClient(t, si, "gemini-2.5-pro", nil)
			c.google, c.secrets, c.identity = nil, nil, &cloudIdentity{getenv: func(k string) string { return env[k] }}
			_, err := c.complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "hi"}}, nil)
			if err == nil || strings.Contains(err.Error(), testGoogleToken) || !strings.Contains(err.Error(), "refused the credentials") {
				t.Errorf("%v", err)
			}
			if len(c.tokenCache.tokens) != 0 {
				t.Error("a refused token is kept")
			}
		})
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}
