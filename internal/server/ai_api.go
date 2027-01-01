package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The console assistant: a chat that sends the conversation to a model
// provider an administrator connected (Settings → AI) with the MCP tool
// registry offered as tools, and runs the tools the model calls as the
// signed-in user. It is off until a connection exists and an
// administrator turns it on; using it needs ai.use, and each tool still
// needs its own permission, so the assistant can read nothing its user
// could not read in the console. Action tools only file approval requests,
// as they do over MCP. Every tool call is audited before it runs.
//
// What the tools return is endpoint data, and it goes to the provider.
// Settings says so, and can restrict the assistant to self-hosted
// (OpenAI-compatible) connections. Streaming is in ai_stream.go, keeping
// conversations in ai_conversations.go.

const (
	settingAIEnabled         = "ai.enabled"
	settingAISelfHostedOnly  = "ai.self_hosted_only"
	settingAIKeepDays        = "ai.conversation_days"
	aiMaxSteps               = 8
	aiChatTimeout            = 3 * time.Minute
	aiMaxHistory             = 40
	aiQuestionsPerMinute     = 10
	aiMaxMessageBytes        = 32 << 10
	aiMaxToolResultBytes     = 24 << 10
	aiAuditArgumentsMaxBytes = 1000
)

func aiKeyAAD(id string) string { return "ai_connection/api_key/" + id }

// aiConnectionView is a connection as the API shows it: never the key,
// only whether one is stored.
type aiConnectionView struct {
	store.AIConnection
	KeySet     bool `json:"key_set"`
	SelfHosted bool `json:"self_hosted"`
}

func viewAIConnection(c store.AIConnection) aiConnectionView {
	return aiConnectionView{AIConnection: c, KeySet: c.APIKey != "", SelfHosted: c.Provider == aiOpenAICompatible}
}

// aiSettingsResponse is what GET /api/ai/settings answers.
type aiSettingsResponse struct {
	// Enabled is the administrator's switch; the assistant also needs a
	// connection.
	Enabled bool `json:"enabled"`
	// SelfHostedOnly restricts the assistant to OpenAI-compatible
	// connections, which an operator runs themselves.
	SelfHostedOnly bool `json:"self_hosted_only"`
	// ConversationDays is how long a conversation is kept after its last
	// answer, for its owner only. 0 keeps none.
	ConversationDays int                `json:"conversation_days"`
	Connections      []aiConnectionView `json:"connections"`
	// Providers names each provider type.
	Providers map[string]string `json:"providers"`
	// VaultConfigured says whether API keys can be stored: they are
	// sealed with the credential encryption key.
	VaultConfigured bool `json:"vault_configured"`
}

func (s *Server) aiSettings(ctx context.Context) (enabled, selfHostedOnly bool) {
	if s.store == nil {
		return false, false
	}
	e, _ := s.store.GetSetting(ctx, settingAIEnabled)
	h, _ := s.store.GetSetting(ctx, settingAISelfHostedOnly)
	return e == "true", h == "true"
}

func (s *Server) handleGetAISettings(w http.ResponseWriter, r *http.Request) {
	conns, err := s.store.ListAIConnections(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	enabled, selfHosted := s.aiSettings(r.Context())
	out := aiSettingsResponse{Enabled: enabled, SelfHostedOnly: selfHosted,
		ConversationDays: s.aiKeepDays(r.Context()), Connections: []aiConnectionView{},
		Providers: aiProviders, VaultConfigured: s.vault != nil}
	for _, c := range conns {
		out.Connections = append(out.Connections, viewAIConnection(c))
	}
	writeJSONResponse(w, out)
}

// putAISettingsRequest is the body of PUT /api/ai/settings. A field left
// out stays as it is.
type putAISettingsRequest struct {
	Enabled        bool `json:"enabled"`
	SelfHostedOnly bool `json:"self_hosted_only"`
	// ConversationDays is how many days conversations are kept, up to 365.
	// 0 keeps none, and deletes everybody's.
	ConversationDays *int `json:"conversation_days"`
}

func (s *Server) handlePutAISettings(w http.ResponseWriter, r *http.Request) {
	var req putAISettingsRequest
	for key, dst := range map[string]*bool{settingAIEnabled: &req.Enabled, settingAISelfHostedOnly: &req.SelfHostedOnly} {
		v, err := s.store.GetSetting(r.Context(), key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		*dst = v == "true"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	days, err := s.aiKeepDaysSetting(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if req.ConversationDays != nil {
		days = *req.ConversationDays
	}
	if days < 0 || days > aiMaxKeepDays {
		http.Error(w, fmt.Sprintf("conversation_days must be between 0 (keep none) and %d", aiMaxKeepDays), http.StatusBadRequest)
		return
	}
	u := auth.CurrentUser(r.Context())
	if err := s.auditStrict(r.Context(), auditEvent{Action: "settings.ai", Actor: u.Username, Target: "AI assistant",
		Severity: "notice", Detail: map[string]any{"enabled": req.Enabled, "self_hosted_only": req.SelfHostedOnly, "conversation_days": days}}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	for k, v := range map[string]any{settingAIEnabled: req.Enabled, settingAISelfHostedOnly: req.SelfHostedOnly, settingAIKeepDays: days} {
		if err := s.store.SetSetting(r.Context(), k, fmt.Sprint(v), u.Username); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	// At once rather than at the next hourly pass: whoever turned keeping
	// off expects nothing to be left.
	if _, err := s.pruneAIConversations(r.Context(), time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.handleGetAISettings(w, r)
}

// saveAIConnectionRequest is the body of POST /api/ai/connections and
// PUT /api/ai/connections/{id}.
type saveAIConnectionRequest struct {
	Name     string `json:"name" api:"required"`
	Provider string `json:"provider" api:"required"`
	// BaseURL is required for Azure OpenAI (the resource endpoint) and
	// OpenAI-compatible servers; optional for the others, except Bedrock
	// and Vertex AI, which take none.
	BaseURL string `json:"base_url"`
	// Region is the AWS region (Bedrock) or Google Cloud location (Vertex
	// AI, also global, us or eu) the model is called in. Required for
	// those two.
	Region string `json:"region"`
	// Project is the Google Cloud project for Vertex AI. Empty means the
	// service account's own.
	Project string `json:"project"`
	// Model is the model ID, or for Azure OpenAI the deployment name. On
	// Vertex AI, models of others than Google and Anthropic are written
	// with their publisher, such as mistralai/mistral-medium-3.
	Model string `json:"model" api:"required"`
	// APIKey replaces the stored key when set. Leave it empty to keep the
	// current one; it is never returned. For Bedrock it is the secret
	// access key, for Vertex AI the service account's whole JSON key file.
	APIKey string `json:"api_key" api:"writeonly"`
	// AccessKeyID goes with a Bedrock secret access key.
	AccessKeyID string `json:"access_key_id" api:"writeonly"`
	// SessionToken goes with a temporary Bedrock access key.
	SessionToken string `json:"session_token" api:"writeonly"`
	// ServerIdentity calls Bedrock or Vertex AI as the machine or workload
	// mustra runs on (an instance's role, workload identity) in place of a
	// key; a stored key is removed.
	ServerIdentity bool `json:"server_identity"`
	// ClearKey removes the stored key (a local server that needs none).
	ClearKey  bool `json:"clear_key"`
	MaxTokens int  `json:"max_tokens"`
}

// aiCheckURL accepts https anywhere and plain http only to a host on the
// internal destinations allowlist. Where the address may lead is checked
// again when connecting.
func aiCheckURL(raw string, allowed map[string]bool) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("the base URL is not a valid absolute URL")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowed[host] {
			return nil
		}
		return fmt.Errorf("the base URL must use https unless %s is on the internal destinations allowlist (Administration → Network Allowlists)", host)
	}
	return errors.New("the base URL must be an https URL")
}

func (s *Server) handleSaveAIConnection(w http.ResponseWriter, r *http.Request) {
	var req saveAIConnectionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	req.Name, req.Model, req.BaseURL = strings.TrimSpace(req.Name), strings.TrimSpace(req.Model), strings.TrimSpace(req.BaseURL)
	if _, ok := aiProviders[req.Provider]; !ok {
		http.Error(w, "provider must be anthropic, openai, azure_openai, gemini, bedrock, vertex or openai_compatible", http.StatusBadRequest)
		return
	}
	if req.Name == "" || req.Model == "" {
		http.Error(w, "name and model are required", http.StatusBadRequest)
		return
	}
	if req.MaxTokens < 0 || req.MaxTokens > 200000 {
		http.Error(w, "max_tokens must be between 0 (the default) and 200000", http.StatusBadRequest)
		return
	}
	if req.BaseURL == "" && (req.Provider == aiAzureOpenAI || req.Provider == aiOpenAICompatible) {
		http.Error(w, "this provider needs a base URL", http.StatusBadRequest)
		return
	}
	if req.ServerIdentity && req.Provider != aiBedrock && req.Provider != aiVertex {
		http.Error(w, "server_identity is for Amazon Bedrock and Google Vertex AI", http.StatusBadRequest)
		return
	}
	if req.ServerIdentity && (req.APIKey != "" || req.AccessKeyID != "" || req.SessionToken != "") {
		http.Error(w, "with server_identity no key is stored: leave the key out", http.StatusBadRequest)
		return
	}
	secret, err := req.cloudSecret()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.BaseURL != "" {
		if err := aiCheckURL(req.BaseURL, s.webhookAllowedHosts(r.Context())); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	c := store.AIConnection{ID: r.PathValue("id"), Name: req.Name, Provider: req.Provider, BaseURL: req.BaseURL,
		Region: req.Region, Project: req.Project, Model: req.Model, ServerIdentity: req.ServerIdentity, MaxTokens: req.MaxTokens, CreatedBy: auth.CurrentUser(r.Context()).Username}
	if c.ID == "" {
		c.ID = idgen.New("aic-")
	} else {
		cur, err := s.store.GetAIConnection(r.Context(), c.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if cur == nil {
			http.Error(w, "no such connection", http.StatusNotFound)
			return
		}
		c.CreatedBy, c.APIKey = cur.CreatedBy, cur.APIKey
		// The key follows its provider: sending the stored key somewhere
		// else needs it typed again.
		if cur.APIKey != "" && req.APIKey == "" && !req.ClearKey && !req.ServerIdentity && (cur.Provider != req.Provider || cur.BaseURL != req.BaseURL) {
			http.Error(w, "the provider or base URL changed: enter the API key again", http.StatusBadRequest)
			return
		}
	}
	switch {
	case req.ClearKey, req.ServerIdentity:
		c.APIKey = ""
	case req.APIKey != "":
		if s.vault == nil {
			http.Error(w, "API keys are stored encrypted, and no credential encryption key is configured (MUSTRA_CREDENTIAL_ENCRYPTION_KEY)", http.StatusServiceUnavailable)
			return
		}
		sealed, err := sealWith(s.vault, aiKeyAAD(c.ID), secret)
		if err != nil {
			http.Error(w, "could not encrypt the API key", http.StatusInternalServerError)
			return
		}
		c.APIKey = sealed
	}
	if c.APIKey == "" && !c.ServerIdentity && c.Provider != aiOpenAICompatible {
		http.Error(w, "this provider needs an API key", http.StatusBadRequest)
		return
	}
	if err := s.auditStrict(r.Context(), auditEvent{Action: "settings.ai_connection", Actor: auth.CurrentUser(r.Context()).Username,
		Target: c.Name, Severity: "notice", Detail: map[string]any{"id": c.ID, "provider": c.Provider, "base_url": c.BaseURL,
			"region": c.Region, "project": c.Project, "model": c.Model, "server_identity": c.ServerIdentity, "key_changed": req.APIKey != "" || req.ClearKey}}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	if err := s.store.UpsertAIConnection(r.Context(), c); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saved, err := s.store.GetAIConnection(r.Context(), c.ID)
	if err != nil || saved == nil {
		http.Error(w, "saved, but could not read it back", http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, viewAIConnection(*saved))
}

func (s *Server) handleDeleteAIConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := s.store.GetAIConnection(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if c == nil {
		http.Error(w, "no such connection", http.StatusNotFound)
		return
	}
	if err := s.auditStrict(r.Context(), auditEvent{Action: "settings.ai_connection_delete", Actor: auth.CurrentUser(r.Context()).Username,
		Target: c.Name, Severity: "notice", Detail: map[string]any{"id": id}}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	ok, err := s.store.DeleteAIConnection(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such connection", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// cloudSecret checks what only a cloud provider's connection has, and is
// the key to store: for Bedrock and Vertex AI the parts of it that are used,
// as JSON. Neither takes a base URL: their credentials go to the provider's
// own host, worked out from the region.
func (req *saveAIConnectionRequest) cloudSecret() (string, error) {
	key := strings.TrimSpace(req.APIKey)
	req.Region, req.Project = strings.TrimSpace(req.Region), strings.TrimSpace(req.Project)
	if req.Provider != aiBedrock && req.Provider != aiVertex {
		req.Region, req.Project = "", ""
		return key, nil
	}
	if req.BaseURL != "" {
		return "", errors.New("this provider takes no base URL: its address follows from the region")
	}
	if req.Provider == aiBedrock {
		req.Project = ""
		if !awsRegion.MatchString(req.Region) {
			return "", errors.New("enter the AWS region the model is called in, such as us-east-1")
		}
		if len(req.Model) > 2048 || !bedrockModel.MatchString(req.Model) {
			return "", errors.New("the model must be a Bedrock model ID, inference profile ID or ARN")
		}
		c := awsCredentials{AccessKeyID: strings.TrimSpace(req.AccessKeyID), SecretAccessKey: key, SessionToken: strings.TrimSpace(req.SessionToken)}
		if key == "" {
			if c.AccessKeyID != "" || c.SessionToken != "" {
				return "", errors.New("enter the secret access key together with the access key ID and session token")
			}
			return "", nil
		}
		if err := c.check(); err != nil {
			return "", err
		}
		raw, err := json.Marshal(c)
		return string(raw), err
	}
	if !vertexLocation.MatchString(req.Region) {
		return "", errors.New("enter the Google Cloud location the model is called in, such as us-central1 or global")
	}
	if !vertexModel.MatchString(req.Model) {
		return "", errors.New("the model must be a model ID, such as gemini-2.5-pro")
	}
	if req.Project != "" && !googleProject.MatchString(req.Project) {
		return "", errors.New("that is not a Google Cloud project ID")
	}
	if key == "" {
		if req.Project == "" {
			return "", errors.New("enter the Google Cloud project")
		}
		return "", nil
	}
	a, err := parseGoogleKeyFile(key)
	if err != nil {
		return "", err
	}
	if req.Project = firstNonEmpty(req.Project, a.ProjectID); req.Project == "" {
		return "", errors.New("enter the Google Cloud project: the key file does not name one")
	}
	raw, err := json.Marshal(a)
	return string(raw), err
}

// aiClientFor opens a connection's key and builds its client.
func (s *Server) aiClientFor(ctx context.Context, c store.AIConnection) (*aiClient, error) {
	key, err := openWith(s.vault, aiKeyAAD(c.ID), c.APIKey)
	if err != nil {
		return nil, errors.New("the stored API key cannot be decrypted; enter it again")
	}
	client := &aiClient{provider: c.Provider, baseURL: c.BaseURL, model: c.Model, apiKey: key, maxTokens: c.MaxTokens,
		http: guardedHTTPClient(s.webhookAllowedHosts(ctx), aiTimeout)}
	switch c.Provider {
	case aiBedrock:
		if !c.ServerIdentity {
			client.aws, err = parseAWSCredentials(key)
		} else if awsRegion.MatchString(c.Region) {
			client.aws, err = s.cloudIdentity.awsCredentials(ctx, client.http, c.Region)
		} else {
			err = errors.New("the connection's AWS region is not valid")
		}
		if err != nil {
			return nil, err
		}
		client.secrets = []string{client.aws.SecretAccessKey, client.aws.SessionToken, client.aws.AccessKeyID}
	case aiVertex:
		client.tokenCache = &s.googleTokens
		if c.ServerIdentity {
			client.identity = &s.cloudIdentity
			break // signed in when a token is needed
		}
		if client.google, err = parseGoogleAccount(key); err != nil {
			return nil, err
		}
		client.secrets = []string{client.google.PrivateKey}
	default:
		return client, nil
	}
	// The stored key is JSON around the credentials and is never sent
	// itself. Nor is anything sent on to where an answer points.
	client.apiKey, client.region, client.project = "", c.Region, c.Project
	client.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}

// aiTestResponse is what POST /api/ai/connections/{id}/test answers.
type aiTestResponse struct {
	OK    bool   `json:"ok"`
	Reply string `json:"reply,omitempty"`
	Error string `json:"error,omitempty"`
}

func (s *Server) handleTestAIConnection(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.GetAIConnection(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if c == nil {
		http.Error(w, "no such connection", http.StatusNotFound)
		return
	}
	client, err := s.aiClientFor(r.Context(), *c)
	if err != nil {
		writeJSONResponse(w, aiTestResponse{Error: err.Error()})
		return
	}
	client.maxTokens = 32
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	reply, err := client.complete(ctx, "You are checking that a connection works.",
		[]aiMessage{{Role: "user", Text: "Reply with the single word OK."}}, nil)
	if err != nil {
		writeJSONResponse(w, aiTestResponse{Error: err.Error()})
		return
	}
	writeJSONResponse(w, aiTestResponse{OK: true, Reply: clip(strings.TrimSpace(reply.Text), 200)})
}

// aiStatusResponse is what GET /api/ai/status answers: whether the
// assistant can be used, and with which connections.
type aiStatusResponse struct {
	Available bool `json:"available"`
	// Reason says why not, when it cannot.
	Reason      string             `json:"reason,omitempty"`
	Connections []aiConnectionPick `json:"connections"`
	// Provider data notice, for the page to show.
	Notice string `json:"notice"`
	// ConversationDays is how long the caller's conversations are kept
	// after their last answer; 0 when they are not, as for an API token.
	ConversationDays int `json:"conversation_days"`
}

type aiConnectionPick struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Provider   string `json:"provider"`
	Model      string `json:"model"`
	SelfHosted bool   `json:"self_hosted"`
}

const aiNotice = "Your questions, and what the assistant's tools read about your endpoints to answer them, are sent to the model provider of the connection you choose."

// aiUsable lists the connections the assistant may use now, or why none.
func (s *Server) aiUsable(ctx context.Context) ([]store.AIConnection, string, error) {
	enabled, selfHosted := s.aiSettings(ctx)
	if !enabled {
		return nil, "The assistant is turned off. An administrator can turn it on under Administration → AI.", nil
	}
	conns, err := s.store.ListAIConnections(ctx)
	if err != nil {
		return nil, "", err
	}
	var out []store.AIConnection
	for _, c := range conns {
		if selfHosted && c.Provider != aiOpenAICompatible {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		if selfHosted && len(conns) > 0 {
			return nil, "The assistant is limited to self-hosted connections, and none is set up.", nil
		}
		return nil, "No model connection is set up yet. An administrator can add one under Administration → AI.", nil
	}
	return out, "", nil
}

func (s *Server) handleAIStatus(w http.ResponseWriter, r *http.Request) {
	conns, reason, err := s.aiUsable(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := aiStatusResponse{Available: len(conns) > 0, Reason: reason, Connections: []aiConnectionPick{}, Notice: aiNotice,
		ConversationDays: s.aiKeepDaysFor(r.Context())}
	for _, c := range conns {
		out.Connections = append(out.Connections, aiConnectionPick{ID: c.ID, Name: c.Name, Provider: aiProviders[c.Provider],
			Model: c.Model, SelfHosted: c.Provider == aiOpenAICompatible})
	}
	writeJSONResponse(w, out)
}

// aiChatRequest is the body of POST /api/ai/chat: the conversation so
// far, as the page keeps it, oldest first, ending with the user's turn.
type aiChatRequest struct {
	// ConnectionID picks the connection; empty means the first usable one.
	ConnectionID string          `json:"connection_id"`
	Messages     []aiChatMessage `json:"messages" api:"required"`
	// Stream asks for the answer as it is written, as server-sent events:
	// each one's data is a JSON object whose type is text (more of the
	// answer, in text), tool or tool_result (a tool call starts or ended,
	// in call), done (answer holds what the request answers without
	// stream) or error (in error). Text before a tool call is not part of
	// the answer. A question refused before the first event gets an
	// ordinary error status.
	Stream bool `json:"stream"`
	// Keep stores the question and its answer on the server for the
	// caller: in ConversationID, or in a new conversation when that is
	// empty. API tokens keep none, and nothing is kept while an
	// administrator has keeping turned off.
	Keep           bool   `json:"keep"`
	ConversationID string `json:"conversation_id"`
}

type aiChatMessage struct {
	Role    string `json:"role" api:"required"` // user | assistant
	Content string `json:"content" api:"required"`
}

// aiChatResponse is what POST /api/ai/chat answers.
type aiChatResponse struct {
	// Reply is the model's answer, in Markdown. The page renders it with
	// every character escaped and no HTML passed through.
	Reply      string           `json:"reply"`
	ToolCalls  []aiToolCallView `json:"tool_calls"`
	Connection string           `json:"connection"`
	// Stopped says why the answer is incomplete, when it is: the step
	// limit, the time limit, the length limit, an empty answer, an answer
	// the provider withheld, or a provider that failed after a request for
	// approval had been filed.
	Stopped string `json:"stopped,omitempty"`
	// Usage is the tokens the provider counted for this answer, over all
	// the calls it took. Absent when the provider does not say.
	Usage *aiUsage `json:"usage,omitempty"`
	// ConversationID is the conversation the turn was kept in. Absent when
	// it was not kept.
	ConversationID string `json:"conversation_id,omitempty"`
}

// aiToolCallView is one tool the model called, as the page lists it.
type aiToolCallView struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	OK        bool            `json:"ok"`
	Error     string          `json:"error,omitempty"`
	// Action marks a request_* tool: it filed an approval request.
	Action bool `json:"action,omitempty"`
}

func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request) {
	var req aiChatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	// A connection's end is noticed only once its request is read to the
	// end, and closing the page has to stop the provider call.
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
	if len(req.Messages) == 0 || req.Messages[len(req.Messages)-1].Role != "user" {
		http.Error(w, "messages must end with the user's turn", http.StatusBadRequest)
		return
	}
	if len(req.Messages) > aiMaxHistory {
		req.Messages = req.Messages[len(req.Messages)-aiMaxHistory:]
	}
	var msgs []aiMessage
	for _, m := range req.Messages {
		if m.Role != "user" && m.Role != "assistant" {
			http.Error(w, "a message's role must be user or assistant", http.StatusBadRequest)
			return
		}
		if m.Role == "assistant" {
			// A long answer of the model's own must not end the conversation.
			m.Content = clip(m.Content, aiMaxMessageBytes)
			// Conversations kept by older versions hold blank answers, and
			// a provider refuses a conversation with a blank turn in it.
			if strings.TrimSpace(m.Content) == "" {
				m.Content = "(no answer)"
			}
		} else if len(m.Content) > aiMaxMessageBytes {
			http.Error(w, fmt.Sprintf("a message is longer than %d bytes", aiMaxMessageBytes), http.StatusBadRequest)
			return
		}
		msgs = append(msgs, aiMessage{Role: m.Role, Text: m.Content})
	}
	// A conversation the page trimmed may now start with the assistant;
	// providers want the user first.
	for len(msgs) > 0 && msgs[0].Role != "user" {
		msgs = msgs[1:]
	}
	conns, reason, err := s.aiUsable(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(conns) == 0 {
		http.Error(w, reason, http.StatusConflict)
		return
	}
	conn := conns[0]
	if req.ConnectionID != "" {
		found := false
		for _, c := range conns {
			if c.ID == req.ConnectionID {
				conn, found = c, true
			}
		}
		if !found {
			http.Error(w, "that connection is not available to the assistant", http.StatusConflict)
			return
		}
	}
	keep := req.Keep && s.aiKeepDaysFor(r.Context()) > 0
	if keep && req.ConversationID != "" {
		if c, _ := s.openAIConversation(w, r, req.ConversationID); c == nil {
			return
		}
	}
	client, err := s.aiClientFor(r.Context(), conn)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Counted last, so only a question that reaches the provider, and costs
	// something there, uses one.
	u := auth.CurrentUser(r.Context())
	if wait := s.aiQuestions.take(u.Username, aiQuestionsPerMinute, time.Now()); wait > 0 {
		secs := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		http.Error(w, fmt.Sprintf("you have asked %d questions in a minute; wait %d seconds and ask again", aiQuestionsPerMinute, secs), http.StatusTooManyRequests)
		return
	}
	allowed, stop := s.whileAllowed(r, false, func(ctx context.Context) (bool, error) {
		return s.auth.HasPermission(ctx, auth.CurrentUser(ctx), auth.PermAIUse)
	})
	defer stop()
	ctx, cancel := context.WithTimeout(allowed, aiChatTimeout)
	defer cancel()
	tools := s.mcpToolsFor(ctx)
	var events *aiEventWriter
	stopPings := func() {}
	if req.Stream {
		setSSEHeaders(w)
		// nginx holds a response back until its buffer fills unless told.
		w.Header().Set("X-Accel-Buffering", "no")
		events, stopPings = newAIEventWriter(w, cancel, aiStreamPing)
		defer stopPings()
		client.onText = func(text string) { events.send(aiChatEvent{Type: "text", Text: text}) }
	}
	var used []string
	run := func(ctx context.Context, call aiToolCall) (string, bool) {
		if events != nil {
			events.send(aiChatEvent{Type: "tool", Call: &aiToolCallView{Tool: call.Name, Arguments: call.Args}})
		}
		// The answer holds what this tool may read, so opening it again
		// takes the same permission.
		if t, ok := mcpFindTool(call.Name); ok && t.Permission != "" && s.mcpMayUse(ctx, t) {
			used = append(used, t.Permission)
		}
		text, ok := s.aiRunTool(ctx, conn, call)
		if events != nil {
			view := aiViewToolCall(call, text, ok)
			events.send(aiChatEvent{Type: "tool_result", Call: &view})
		}
		return text, ok
	}
	out, err := aiConverse(ctx, client, aiSystemPrompt(u.DisplayName, u.Username), msgs, aiToolSpecs(tools), run)
	out.Connection = conn.Name
	stopPings()
	if allowed.Err() != nil && r.Context().Err() == nil {
		const lost = "you were signed out, or may no longer use the assistant"
		if events != nil && events.begun() {
			events.send(aiChatEvent{Type: "error", Error: lost})
			return
		}
		http.Error(w, lost, http.StatusUnauthorized)
		return
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		// The page was closed: nobody is there to answer, and an answer
		// nobody saw is not kept.
		return
	}
	if err != nil {
		s.logger.Warn("assistant: provider call failed", "connection", conn.Name, "provider", conn.Provider, "error", err)
		if events != nil && events.begun() {
			events.send(aiChatEvent{Type: "error", Error: err.Error()})
			return
		}
		var pe *aiProviderError
		if errors.As(err, &pe) && pe.Status == http.StatusTooManyRequests {
			if pe.RetryAfter != "" {
				w.Header().Set("Retry-After", pe.RetryAfter)
			}
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if keep {
		question := aiKeptMessage{Role: "user", Content: req.Messages[len(req.Messages)-1].Content}
		out.ConversationID = s.keepAITurn(r.Context(), req.ConversationID, question, out, used)
	}
	if events != nil {
		events.send(aiChatEvent{Type: "done", Answer: &out})
		return
	}
	writeJSONResponse(w, out)
}

// aiViewToolCall is a finished tool call as the page lists it: what was
// asked and why it failed, never what it read.
func aiViewToolCall(call aiToolCall, text string, ok bool) aiToolCallView {
	v := aiToolCallView{Tool: call.Name, Arguments: call.Args, OK: ok, Action: strings.HasPrefix(call.Name, "request_")}
	if !ok {
		v.Error = clip(text, 300)
	}
	return v
}

func aiSystemPrompt(display, username string) string {
	who := firstNonEmpty(display, username)
	return "You are the assistant in the mustra console, a fleet-management and endpoint-operations platform, helping " + who + ". " +
		mcpInstructions + " " +
		"Your tools run with " + who + "'s own permissions; a tool refused for want of a permission means they lack it, so say so. " +
		"Answer in concise Markdown. Name endpoints by hostname. Say when a list was truncated, and when data is old or a check could not be evaluated. " +
		"Do not claim to have run, deployed, patched or changed anything: a request_* tool only files an approval request, so give its ID and link and say it waits for somebody else to approve it."
}

func aiToolSpecs(tools []mcpTool) []aiToolSpec {
	out := make([]aiToolSpec, 0, len(tools))
	for _, t := range tools {
		d := t.descriptor()
		out = append(out, aiToolSpec{Name: t.Name, Description: t.Description, Schema: d["inputSchema"].(map[string]any)})
	}
	return out
}

// aiConverse runs the model and its tool calls until it answers without
// calling one, it has taken aiMaxSteps turns, or ctx ends.
func aiConverse(ctx context.Context, client *aiClient, system string, msgs []aiMessage, tools []aiToolSpec,
	run func(context.Context, aiToolCall) (string, bool)) (aiChatResponse, error) {
	out := aiChatResponse{ToolCalls: []aiToolCallView{}}
	for step := 0; ; step++ {
		offer := tools
		if step == aiMaxSteps-1 {
			// The last turn gets no tools, so it has to answer with what it has.
			offer = nil
		}
		reply, err := client.complete(ctx, system, msgs, offer)
		if err != nil {
			if ctx.Err() != nil && len(out.ToolCalls) > 0 {
				out.Stopped = "the time limit was reached before the assistant finished"
				out.Reply = "I ran out of time before finishing. The tools I called are listed below."
				return out, nil
			}
			if slices.ContainsFunc(out.ToolCalls, func(c aiToolCallView) bool { return c.Action && c.OK }) {
				// An error alone would hide the request, and asking again
				// would file it twice.
				out.Stopped = "the model provider failed: " + err.Error()
				out.Reply = "I could not finish this answer, but I had already asked for approval. What I called is listed below; check Approvals before asking again."
				return out, nil
			}
			return out, err
		}
		if reply.Usage != (aiUsage{}) {
			if out.Usage == nil {
				out.Usage = &aiUsage{}
			}
			out.Usage.Input += reply.Usage.Input
			out.Usage.Output += reply.Usage.Output
		}
		if reply.Cut {
			// The cut may have gone through a tool call's arguments, so
			// none of them runs.
			out.Reply = firstNonEmpty(reply.Text, "I reached the length limit before I could answer.")
			out.Stopped = fmt.Sprintf("the answer reached the length limit: %d tokens for this connection, or the model's own limit if that is lower", client.tokens())
			return out, nil
		}
		blank := strings.TrimSpace(reply.Text) == ""
		if reply.Withheld {
			// Nor does a tool call run that the provider took back.
			out.Reply = reply.Text
			if blank {
				out.Reply = "The model or its provider withheld the answer to this question. Asking it differently may help."
			}
			out.Stopped = "the model or its provider's content filter withheld the answer"
			return out, nil
		}
		if len(reply.ToolCalls) == 0 {
			out.Reply = reply.Text
			if blank {
				// The history a page sends back must not hold an empty turn
				// either: Anthropic refuses the next question for it.
				out.Reply = "The model gave an empty answer. Asking again, or with another connection, may help."
				out.Stopped = "the model gave an empty answer"
			}
			return out, nil
		}
		if step >= aiMaxSteps-1 {
			out.Reply = firstNonEmpty(reply.Text, "I reached my step limit before I could answer. The tools I called are listed below.")
			out.Stopped = fmt.Sprintf("the assistant reached its limit of %d steps", aiMaxSteps)
			return out, nil
		}
		msgs = append(msgs, aiMessage{Role: "assistant", Text: reply.Text, ToolCalls: reply.ToolCalls})
		results := aiMessage{Role: "tool"}
		for _, call := range reply.ToolCalls {
			text, ok := run(ctx, call)
			out.ToolCalls = append(out.ToolCalls, aiViewToolCall(call, text, ok))
			results.Results = append(results.Results, aiToolResult{CallID: call.ID, Name: call.Name, Content: text, IsError: !ok})
		}
		msgs = append(msgs, results)
	}
}

// aiRunTool audits one tool call and runs it as the signed-in user. The
// audit row comes first: a call that cannot be recorded does not run.
func (s *Server) aiRunTool(ctx context.Context, conn store.AIConnection, call aiToolCall) (string, bool) {
	u := auth.CurrentUser(ctx)
	if err := s.auditStrict(ctx, auditEvent{Action: "ai.tool_call", Actor: u.Username, Target: call.Name, Severity: "info",
		Detail: map[string]any{"connection": conn.Name, "provider": conn.Provider, "model": conn.Model,
			"arguments": clip(string(call.Args), aiAuditArgumentsMaxBytes)}}); err != nil {
		return "not run: the call could not be recorded in the audit log", false
	}
	var res any
	if t, ok := mcpFindTool(call.Name); ok {
		res = s.mcpOverLimit(ctx, t)
	}
	if res == nil {
		var rpcErr *mcpError
		if res, rpcErr = s.mcpRunTool(withMCPVia(ctx, "the console assistant"), call.Name, call.Args); rpcErr != nil {
			return rpcErr.Message, false
		}
	}
	m, _ := res.(map[string]any)
	text := ""
	if content, ok := m["content"].([]any); ok && len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			text, _ = first["text"].(string)
		}
	}
	if len(text) > aiMaxToolResultBytes {
		text = clip(text, aiMaxToolResultBytes) + " (cut short: ask for fewer rows with limit or a filter)"
	}
	return text, m["isError"] != true
}
