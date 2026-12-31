// Package scim implements enough of SCIM 2.0 (RFC 7643/7644) for an IdP —
// Authentik's outbound SCIM provider is the one this was built and wired
// against, but nothing here is Authentik-specific — to provision console
// users and groups. It's a pragmatic subset, not full RFC compliance: see
// docs/ROADMAP.md for what's deliberately left out (the full SCIM filter
// grammar and PATCH path-expression grammar, in particular — only the
// shapes real IdP provisioning clients actually send are handled).
package scim

import (
	"fmt"
	"strings"
	"time"
)

const (
	schemaUser          = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup         = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaListResponse  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaError         = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaPatchOp       = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaResourceType  = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema        = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	schemaServiceConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
)

type meta struct {
	ResourceType string    `json:"resourceType"`
	Created      time.Time `json:"created"`
	LastModified time.Time `json:"lastModified"`
}

type email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary,omitempty"`
}

type name struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// text is the name as one string. Okta and Entra ID may send only its parts.
func (n name) text() string {
	if n.Formatted != "" {
		return n.Formatted
	}
	return strings.TrimSpace(n.GivenName + " " + n.FamilyName)
}

// userResource is the SCIM User representation.
type userResource struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	Name        *name    `json:"name,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Emails      []email  `json:"emails,omitempty"`
	Active      bool     `json:"active"`
	Meta        meta     `json:"meta"`
}

type groupMember struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
}

// groupResource is the SCIM Group representation.
type groupResource struct {
	Schemas     []string      `json:"schemas"`
	ID          string        `json:"id"`
	ExternalID  string        `json:"externalId,omitempty"`
	DisplayName string        `json:"displayName"`
	Members     []groupMember `json:"members,omitempty"`
	Meta        meta          `json:"meta"`
}

type listResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

// listOf is a list that is complete in one page.
func listOf(resources []any) listResponse {
	return listResponse{Schemas: []string{schemaListResponse}, TotalResults: len(resources), StartIndex: 1, ItemsPerPage: len(resources), Resources: resources}
}

type scimError struct {
	Schemas []string `json:"schemas"`
	Status  string   `json:"status"`
	// ScimType names the kind of refusal, e.g. "uniqueness" (RFC 7644 §3.12).
	ScimType string `json:"scimType,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// patchOp is a SCIM PATCH request body (RFC 7644 §3.5.2), and patchOperation
// one entry in it.
type patchOp struct {
	Schemas    []string         `json:"schemas"`
	Operations []patchOperation `json:"Operations"`
}

type patchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

const (
	userSchemaPrefix  = "urn:ietf:params:scim:schemas:core:2.0:user:"
	groupSchemaPrefix = "urn:ietf:params:scim:schemas:core:2.0:group:"
)

// changes returns the operations with op and path in the one spelling the
// handlers read. Neither has a letter case in SCIM (RFC 7643, 2.1; Entra ID
// sends "Remove"), the path may carry the schema's URN, and without a path the
// value holds the attributes (RFC 7644, 3.5.2). An operation read as unknown
// for any of these was skipped and answered with success, so a person taken
// out of a group or deactivated at the identity provider kept their access.
func (p patchOp) changes(schemaPrefix string) ([]patchOperation, error) {
	path := func(s string) string {
		s = strings.TrimSpace(s)
		if len(s) > len(schemaPrefix) && strings.EqualFold(s[:len(schemaPrefix)], schemaPrefix) {
			s = s[len(schemaPrefix):]
		}
		for _, known := range []string{"active", "members", "displayName", "userName", "externalId", "emails", "name", "name.formatted"} {
			if strings.EqualFold(s, known) {
				return known
			}
		}
		return s
	}
	var out []patchOperation
	for _, op := range p.Operations {
		op.Op = strings.ToLower(strings.TrimSpace(op.Op))
		if op.Op != "add" && op.Op != "remove" && op.Op != "replace" {
			return nil, fmt.Errorf("unknown op %q", op.Op)
		}
		if op.Path = path(op.Path); op.Path != "" {
			out = append(out, op)
			continue
		}
		attrs, ok := op.Value.(map[string]any)
		if !ok || op.Op == "remove" {
			return nil, fmt.Errorf("%s needs a path", op.Op)
		}
		for name, v := range attrs {
			out = append(out, patchOperation{Op: op.Op, Path: path(name), Value: v})
		}
	}
	return out, nil
}

// emailValue is the one address kept of a user's emails: the one marked
// primary, else the first.
func emailValue(emails []email) string {
	for _, e := range emails {
		if e.Primary && e.Value != "" {
			return e.Value
		}
	}
	if len(emails) == 0 {
		return ""
	}
	return emails[0].Value
}

// boolValue reads a boolean, which Entra ID also sends as text.
func boolValue(v any) (value, ok bool) {
	switch v := v.(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}
