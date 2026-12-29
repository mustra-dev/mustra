package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Calling Bedrock or Vertex AI as the machine or workload the server runs on,
// with no key stored: what AWS's and Google's own libraries call default
// credentials. Looked for in the order those do, leaving out the files and
// programs of a developer's machine:
//
//   - AWS: access key variables, a web identity token (EKS, or any OpenID
//     Connect issuer), the container's credentials (ECS, EKS Pod Identity),
//     the instance's role (IMDSv2 only).
//   - Google: the file GOOGLE_APPLICATION_CREDENTIALS names (a service
//     account's key, or workload identity federation), the metadata server
//     (Compute Engine, GKE, Cloud Run).
//
// All of it comes from the server's own environment, never from a request:
// a connection only says that it wants this.

const (
	awsInstanceMetadata    = "http://169.254.169.254"
	awsContainerHost       = "http://169.254.170.2"
	googleMetadataHost     = "169.254.169.254"
	googleExchangeURL      = "https://sts.googleapis.com/v1/token"
	googleImpersonationURL = "https://iamcredentials.googleapis.com/"

	identityMaxBytes = 64 << 10
	// identityEarly is how long before its end a credential is replaced: an
	// answer takes minutes.
	identityEarly = 5 * time.Minute
)

// identityHTTP reaches the metadata services: link-local addresses that the
// guarded client refuses, never through a proxy, and at once or not at all.
var identityHTTP = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		DisableKeepAlives: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// cloudIdentity is the server's own identity at a cloud provider. Its zero
// value is ready to use.
type cloudIdentity struct {
	// getenv and local are os.Getenv and identityHTTP unless a test says so.
	getenv func(string) string
	local  *http.Client

	mu  sync.Mutex
	aws map[string]awsLease // by region, which is where a role is assumed
}

type awsLease struct {
	cred  awsCredentials
	until time.Time
}

func (i *cloudIdentity) env(name string) string {
	if i.getenv != nil {
		return strings.TrimSpace(i.getenv(name))
	}
	return strings.TrimSpace(os.Getenv(name))
}

// fetch makes one request and returns the body of a 200.
func (i *cloudIdentity) fetch(ctx context.Context, client *http.Client, method, target string, header map[string]string, body []byte) ([]byte, http.Header, error) {
	if client == nil {
		if client = i.local; client == nil {
			client = identityHTTP
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, nil, errors.New("its address is not valid")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, identityMaxBytes))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return data, resp.Header, &identityRefusal{resp.StatusCode}
	}
	return data, resp.Header, nil
}

type identityRefusal struct{ status int }

func (e *identityRefusal) Error() string { return fmt.Sprintf("it answered HTTP %d", e.status) }

// readIdentityFile reads a token the platform keeps fresh in a file.
func readIdentityFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, identityMaxBytes))
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(string(data)); s != "" {
		return s, nil
	}
	return "", errors.New(path + " is empty")
}

// --- AWS --------------------------------------------------------------------

var (
	awsRoleARN     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,600}$`)
	awsSessionName = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
)

// awsCredentials are the server's own, for calls to region. public reaches
// AWS itself.
func (i *cloudIdentity) awsCredentials(ctx context.Context, public *http.Client, region string) (*awsCredentials, error) {
	now := time.Now()
	i.mu.Lock()
	lease, ok := i.aws[region]
	i.mu.Unlock()
	if ok && now.Before(lease.until) {
		return &lease.cred, nil
	}
	lease, err := i.findAWS(ctx, public, region)
	if err != nil {
		return nil, err
	}
	if lease.cred.check() != nil {
		return nil, errors.New("the AWS credentials this server was given are not valid")
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.aws == nil {
		i.aws = map[string]awsLease{}
	}
	lease.until = lease.until.Add(-identityEarly)
	i.aws[region] = lease
	return &lease.cred, nil
}

func (i *cloudIdentity) findAWS(ctx context.Context, public *http.Client, region string) (awsLease, error) {
	if id := i.env("AWS_ACCESS_KEY_ID"); id != "" {
		return awsLease{cred: awsCredentials{AccessKeyID: id, SecretAccessKey: i.env("AWS_SECRET_ACCESS_KEY"), SessionToken: i.env("AWS_SESSION_TOKEN")}}, nil
	}
	if file := i.env("AWS_WEB_IDENTITY_TOKEN_FILE"); file != "" {
		l, err := i.awsWebIdentity(ctx, public, region, file)
		if err != nil {
			return l, fmt.Errorf("AWS did not accept this server's web identity: %w", err)
		}
		return l, nil
	}
	if relative, full := i.env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), i.env("AWS_CONTAINER_CREDENTIALS_FULL_URI"); relative != "" || full != "" {
		l, err := i.awsContainer(ctx, relative, full)
		if err != nil {
			return l, fmt.Errorf("the container's AWS credentials could not be read: %w", err)
		}
		return l, nil
	}
	if strings.EqualFold(i.env("AWS_EC2_METADATA_DISABLED"), "true") {
		return awsLease{}, errors.New("this server has no AWS identity: no variable names one, and AWS_EC2_METADATA_DISABLED is set")
	}
	l, err := i.awsInstance(ctx)
	if err != nil {
		return l, fmt.Errorf("no AWS identity was found for this server: %w", err)
	}
	return l, nil
}

// awsWebIdentity trades an OpenID Connect token for a role's credentials.
func (i *cloudIdentity) awsWebIdentity(ctx context.Context, public *http.Client, region, file string) (awsLease, error) {
	role, session := i.env("AWS_ROLE_ARN"), cmp.Or(i.env("AWS_ROLE_SESSION_NAME"), "mustra")
	if !awsRoleARN.MatchString(role) || !awsSessionName.MatchString(session) {
		return awsLease{}, errors.New("AWS_ROLE_ARN or AWS_ROLE_SESSION_NAME is missing or not valid")
	}
	token, err := readIdentityFile(file)
	if err != nil {
		return awsLease{}, err
	}
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {role}, "RoleSessionName": {session}, "WebIdentityToken": {token}}
	data, _, err := i.fetch(ctx, public, http.MethodPost, "https://sts."+region+".amazonaws.com/",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	if err != nil {
		var e struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		if xml.Unmarshal(data, &e) == nil && e.Code != "" {
			return awsLease{}, errors.New(clip(strings.ReplaceAll(e.Code+": "+e.Message, token, "[token]"), 300))
		}
		return awsLease{}, err
	}
	var out struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if xml.Unmarshal(data, &out) != nil {
		return awsLease{}, errors.New("its answer cannot be read")
	}
	c := out.Credentials
	return awsLease{awsCredentials{c.AccessKeyID, c.SecretAccessKey, c.SessionToken}, c.Expiration}, nil
}

// awsContainer asks the agent beside a container. A full address may only be
// https, this machine, or one of the two that ECS and EKS use, as in AWS's
// own libraries: it is sent the container's token.
func (i *cloudIdentity) awsContainer(ctx context.Context, relative, full string) (awsLease, error) {
	target := full
	if relative != "" {
		if !strings.HasPrefix(relative, "/") {
			return awsLease{}, errors.New("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not valid")
		}
		target = awsContainerHost + relative
	} else if !awsContainerAddress(full) {
		return awsLease{}, errors.New("AWS_CONTAINER_CREDENTIALS_FULL_URI is neither https nor an address of this machine")
	}
	header := map[string]string{}
	token := i.env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if file := i.env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); file != "" {
		var err error
		if token, err = readIdentityFile(file); err != nil {
			return awsLease{}, err
		}
	}
	if token != "" {
		header["Authorization"] = token
	}
	data, _, err := i.fetch(ctx, nil, http.MethodGet, target, header, nil)
	if err != nil {
		return awsLease{}, err
	}
	return parseAWSLease(data)
}

func awsContainerAddress(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && err == nil && (ip.IsLoopback() || ip == netip.MustParseAddr("169.254.170.2") ||
		ip == netip.MustParseAddr("169.254.170.23") || ip == netip.MustParseAddr("fd00:ec2::23"))
}

// awsInstance asks the instance's metadata service for its role, with a
// session token (IMDSv2).
func (i *cloudIdentity) awsInstance(ctx context.Context) (awsLease, error) {
	base := strings.TrimSuffix(cmp.Or(i.env("AWS_EC2_METADATA_SERVICE_ENDPOINT"), awsInstanceMetadata), "/")
	token, _, err := i.fetch(ctx, nil, http.MethodPut, base+"/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "300"}, nil)
	if err != nil {
		return awsLease{}, fmt.Errorf("the instance metadata service did not answer (%w). On an EC2 instance, a server in a container needs the instance's metadata hop limit to be 2", err)
	}
	header := map[string]string{"X-aws-ec2-metadata-token": string(token)}
	const roles = "/latest/meta-data/iam/security-credentials/"
	names, _, err := i.fetch(ctx, nil, http.MethodGet, base+roles, header, nil)
	role, _, _ := strings.Cut(strings.TrimSpace(string(names)), "\n")
	var refused *identityRefusal
	if errors.As(err, &refused) && refused.status == http.StatusNotFound || err == nil && role == "" {
		return awsLease{}, errors.New("this instance has no IAM role")
	}
	if err != nil {
		return awsLease{}, fmt.Errorf("the instance metadata service: %w", err)
	}
	data, _, err := i.fetch(ctx, nil, http.MethodGet, base+roles+url.PathEscape(role), header, nil)
	if err != nil {
		return awsLease{}, fmt.Errorf("the instance metadata service: %w", err)
	}
	return parseAWSLease(data)
}

func parseAWSLease(data []byte) (awsLease, error) {
	var out struct {
		Code            string
		AccessKeyID     string `json:"AccessKeyId"`
		SecretAccessKey string
		Token           string
		Expiration      time.Time
	}
	if json.Unmarshal(data, &out) != nil || out.AccessKeyID == "" {
		return awsLease{}, errors.New("its answer holds no credentials")
	}
	return awsLease{awsCredentials{out.AccessKeyID, out.SecretAccessKey, out.Token}, out.Expiration}, nil
}

// --- Google -----------------------------------------------------------------

// googleFederation is a workload identity federation file: where this
// workload's own token is, and what Google takes it for. Kinds that run a
// program are left out.
type googleFederation struct {
	Audience         string `json:"audience"`
	SubjectTokenType string `json:"subject_token_type"`
	TokenURL         string `json:"token_url"`
	ImpersonationURL string `json:"service_account_impersonation_url"`
	Source           struct {
		File    string            `json:"file"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Format  struct {
			Type  string `json:"type"`
			Field string `json:"subject_token_field_name"`
		} `json:"format"`
	} `json:"credential_source"`
}

// googleAccess is what a Vertex AI connection signs in with: a service
// account's key, or an access token that is good until a time.
type googleAccess struct {
	account *googleServiceAccount
	token   string
	until   time.Time
}

func (i *cloudIdentity) googleAccess(ctx context.Context, public *http.Client) (googleAccess, error) {
	file := i.env("GOOGLE_APPLICATION_CREDENTIALS")
	if file == "" {
		a, err := i.googleMetadata(ctx)
		if err != nil {
			err = fmt.Errorf("no Google Cloud identity was found for this server: %w", err)
		}
		return a, err
	}
	raw, err := readIdentityFile(file)
	if err != nil {
		return googleAccess{}, fmt.Errorf("GOOGLE_APPLICATION_CREDENTIALS: %w", err)
	}
	var kind struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal([]byte(raw), &kind)
	switch kind.Type {
	case "service_account":
		a, err := parseGoogleKeyFile(raw)
		if err != nil {
			return googleAccess{}, fmt.Errorf("GOOGLE_APPLICATION_CREDENTIALS: %w", err)
		}
		return googleAccess{account: a}, nil
	case "external_account":
		var f googleFederation
		if json.Unmarshal([]byte(raw), &f) != nil {
			return googleAccess{}, errors.New("GOOGLE_APPLICATION_CREDENTIALS: the file cannot be read")
		}
		a, err := i.googleFederated(ctx, public, f)
		if err != nil {
			err = fmt.Errorf("workload identity federation: %w", err)
		}
		return a, err
	}
	return googleAccess{}, errors.New("GOOGLE_APPLICATION_CREDENTIALS must be a service account's key or a workload identity federation file")
}

func (i *cloudIdentity) googleMetadata(ctx context.Context) (googleAccess, error) {
	target := "http://" + cmp.Or(i.env("GCE_METADATA_HOST"), googleMetadataHost) + "/computeMetadata/v1/instance/service-accounts/default/token"
	now := time.Now()
	data, header, err := i.fetch(ctx, nil, http.MethodGet, target, map[string]string{"Metadata-Flavor": "Google"}, nil)
	if err != nil {
		return googleAccess{}, fmt.Errorf("the metadata server did not give a token (%w)", err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	// Other clouds have a service at this address too.
	if header.Get("Metadata-Flavor") != "Google" || json.Unmarshal(data, &out) != nil || out.AccessToken == "" {
		return googleAccess{}, errors.New("the metadata server's answer is not Google's")
	}
	return googleAccess{token: out.AccessToken, until: now.Add(time.Duration(out.ExpiresIn) * time.Second)}, nil
}

func (i *cloudIdentity) googleFederated(ctx context.Context, public *http.Client, f googleFederation) (googleAccess, error) {
	if f.TokenURL != googleExchangeURL || f.ImpersonationURL != "" && !strings.HasPrefix(f.ImpersonationURL, googleImpersonationURL) {
		return googleAccess{}, errors.New("the file's token_url or service_account_impersonation_url is not Google's")
	}
	var subject string
	var err error
	switch {
	case f.Source.File != "":
		subject, err = readIdentityFile(f.Source.File)
	case f.Source.URL != "":
		var data []byte
		data, _, err = i.fetch(ctx, nil, http.MethodGet, f.Source.URL, f.Source.Headers, nil)
		subject = strings.TrimSpace(string(data))
	default:
		err = errors.New("only a credential_source with a file or url is supported")
	}
	if err != nil {
		return googleAccess{}, fmt.Errorf("this server's own token could not be read: %w", err)
	}
	if f.Source.Format.Type == "json" {
		var fields map[string]any
		_ = json.Unmarshal([]byte(subject), &fields)
		if subject, _ = fields[f.Source.Format.Field].(string); subject == "" {
			return googleAccess{}, errors.New("this server's own token is not where the file says")
		}
	}
	now := time.Now()
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "audience": {f.Audience}, "scope": {googleScope},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "subject_token": {subject}, "subject_token_type": {f.SubjectTokenType}}
	data, _, err := i.fetch(ctx, public, http.MethodPost, googleExchangeURL, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(data, &out)
	if err != nil || out.AccessToken == "" {
		if out.Error != "" {
			err = errors.New(clip(strings.ReplaceAll(out.Error+" "+out.Description, subject, "[token]"), 300))
		}
		return googleAccess{}, fmt.Errorf("Google did not accept this server's token: %w", cmp.Or(err, errors.New("it gave none back")))
	}
	if f.ImpersonationURL == "" {
		return googleAccess{token: out.AccessToken, until: now.Add(time.Duration(out.ExpiresIn) * time.Second)}, nil
	}
	body, _ := json.Marshal(map[string]any{"scope": []string{googleScope}})
	data, _, err = i.fetch(ctx, public, http.MethodPost, f.ImpersonationURL,
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + out.AccessToken}, body)
	if err != nil {
		if len(data) > 0 {
			err = errors.New(strings.ReplaceAll(providerErrorText(data), out.AccessToken, "[token]"))
		}
		return googleAccess{}, fmt.Errorf("Google did not let it act as the service account: %w", err)
	}
	var as struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if json.Unmarshal(data, &as) != nil || as.AccessToken == "" {
		return googleAccess{}, errors.New("Google's answer holds no token for the service account")
	}
	return googleAccess{token: as.AccessToken, until: as.ExpireTime}, nil
}
