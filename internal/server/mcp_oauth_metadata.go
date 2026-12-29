package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Client ID Metadata Documents: a client whose identifier is an https URL,
// where a JSON document says who it is and where it may be sent back to.
// The site in the URL vouches for that, which a client that registers
// itself has nobody to do.
//
// The URL comes from whoever made the link the person followed, so this is
// the server fetching an address of a stranger's choosing. It is done only
// for somebody signed in, through the client that refuses internal
// addresses, without following redirects, and with little time and room.

const (
	mcpMetadataTimeout  = 5 * time.Second
	mcpMetadataMaxBytes = 16 << 10
	mcpMetadataMaxURL   = 512
	mcpMetadataMinKeep  = 5 * time.Minute
	mcpMetadataMaxKeep  = 24 * time.Hour
	mcpMetadataEntries  = 200
)

// mcpMetadataCache keeps the documents that were good, for as long as their
// site says within bounds. One that failed is fetched again.
type mcpMetadataCache struct {
	mu      sync.Mutex
	clients map[string]mcpCachedClient
	// client replaces the guarded HTTP client in tests.
	client *http.Client
}

type mcpCachedClient struct {
	client store.MCPOAuthClient
	until  time.Time
}

func (c *mcpMetadataCache) get(id string, now time.Time) *store.MCPOAuthClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.clients[id]; ok && now.Before(e.until) {
		return &e.client
	}
	return nil
}

func (c *mcpMetadataCache) put(client store.MCPOAuthClient, now time.Time, keep time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.clients) >= mcpMetadataEntries {
		c.clients = nil
	}
	if c.clients == nil {
		c.clients = map[string]mcpCachedClient{}
	}
	c.clients[client.ID] = mcpCachedClient{client, now.Add(keep)}
}

// mcpMetadataPattern is a stranger's address the server is ready to fetch:
// https, a host with a domain name rather than an IP address or a bare name
// of the local network, and a path.
var mcpMetadataPattern = regexp.MustCompile(`^https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]*(?::[0-9]{1,5})?/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]+$`)

// mcpMetadataURL reports whether id can be a metadata document's address.
func mcpMetadataURL(id string) bool {
	u, ok := mcpAbsoluteURL(id)
	if !ok || u.Scheme != "https" || len(id) > mcpMetadataMaxURL || u.Path == "" || u.Path == "/" {
		return false
	}
	return !slices.ContainsFunc(strings.Split(u.Path, "/"), func(seg string) bool { return seg == "." || seg == ".." })
}

// mcpMetadataClient is the client described by the document at id.
func (s *Server) mcpMetadataClient(ctx context.Context, id string) (*store.MCPOAuthClient, error) {
	if !mcpMetadataPattern.MatchString(id) || !mcpMetadataURL(id) {
		return nil, errors.New("its identifier is not a valid address")
	}
	if c := s.mcpMetadata.get(id, time.Now()); c != nil {
		return c, nil
	}
	hc := s.mcpMetadata.client
	if hc == nil {
		hc = guardedHTTPClient(nil, mcpMetadataTimeout)
	}
	// A copy, so the redirect rule holds for a test's client too.
	noRedirects := *hc
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return nil, errors.New("its identifier is not a valid address")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := noRedirects.Do(req)
	if err != nil {
		// The reason may name internal addresses; it goes to the log.
		s.logger.Info("fetching mcp client metadata failed", "client_id", id, "error", err)
		return nil, errors.New("its description could not be fetched")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("its description could not be fetched (HTTP %d)", resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "application/json" && !strings.HasSuffix(mt, "+json") {
		return nil, errors.New("its description is not JSON")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, mcpMetadataMaxBytes+1))
	if err != nil || len(raw) > mcpMetadataMaxBytes {
		return nil, errors.New("its description is too large or was cut off")
	}
	var m mcpClientMetadata
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("its description is not valid")
	}
	switch {
	case m.ClientID != id:
		return nil, errors.New("its description is for another client")
	case strings.TrimSpace(m.ClientName) == "" || !m.validRedirects():
		return nil, errors.New("its description lacks a name or valid addresses to return to")
	case m.ClientSecret != "":
		return nil, errors.New("its description contains a secret")
	case m.TokenEndpointAuthMethod != "" && m.TokenEndpointAuthMethod != "none" && !slices.Contains(m.AuthMethodsSupported, "none"):
		return nil, errors.New("it needs a way to authenticate that mustra does not offer")
	}
	c := store.MCPOAuthClient{ID: id, Kind: "metadata", Name: mcpClientName(m.ClientName), RedirectURIs: m.RedirectURIs}
	s.mcpMetadata.put(c, time.Now(), mcpMetadataKeep(resp.Header.Get("Cache-Control")))
	return &c, nil
}

// mcpMetadataKeep is how long a document is kept: what its site says, but
// long enough to decide on the page and never more than a day.
func mcpMetadataKeep(cacheControl string) time.Duration {
	keep := mcpMetadataMinKeep
	for _, d := range strings.Split(cacheControl, ",") {
		if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(d)), "max-age="); ok {
			if n, err := strconv.ParseInt(v, 10, 32); err == nil {
				keep = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(keep, mcpMetadataMinKeep), mcpMetadataMaxKeep)
}
