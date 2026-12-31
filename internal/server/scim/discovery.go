package scim

import (
	"net/http"
	"strings"
)

// attribute describes one attribute of a schema (RFC 7643, 7).
type attribute struct {
	Name          string      `json:"name"`
	Type          string      `json:"type"`
	MultiValued   bool        `json:"multiValued"`
	Description   string      `json:"description"`
	Required      bool        `json:"required"`
	CaseExact     bool        `json:"caseExact"`
	Mutability    string      `json:"mutability"`
	Returned      string      `json:"returned"`
	Uniqueness    string      `json:"uniqueness"`
	SubAttributes []attribute `json:"subAttributes,omitempty"`
}

func attr(name, kind, description string, sub ...attribute) attribute {
	return attribute{Name: name, Type: kind, Description: description, Mutability: "readWrite", Returned: "default", Uniqueness: "none", SubAttributes: sub}
}

// identifying is the attribute a resource has to have and no two share.
func identifying(a attribute) attribute {
	a.Required, a.Uniqueness = true, "server"
	return a
}

func list(a attribute) attribute {
	a.MultiValued = true
	return a
}

// schemas are the attributes that are kept; others are accepted and ignored.
var schemas = []struct {
	id, name, description string
	attributes            []attribute
}{
	{schemaUser, "User", "An account of the console", []attribute{
		identifying(attr("userName", "string", "The name the person signs in with")),
		attr("name", "complex", "The person's name",
			attr("formatted", "string", "The full name"),
			attr("givenName", "string", "The given name"),
			attr("familyName", "string", "The family name")),
		attr("displayName", "string", "The name shown in the console"),
		list(attr("emails", "complex", "Email addresses; the primary one is kept",
			attr("value", "string", "The address"),
			attr("primary", "boolean", "Whether it is the preferred one"))),
		attr("active", "boolean", "Whether the person may sign in"),
	}},
	{schemaGroup, "Group", "A group of accounts, which roles are given to", []attribute{
		identifying(attr("displayName", "string", "The group's name")),
		list(attr("members", "complex", "The accounts in the group",
			attr("value", "string", "The account's id"))),
	}},
}

func (s *Server) handleSchemas(w http.ResponseWriter, r *http.Request) {
	var all []any
	for _, sch := range schemas {
		all = append(all, map[string]any{
			"schemas": []string{schemaSchema}, "id": sch.id, "name": sch.name, "description": sch.description, "attributes": sch.attributes,
			"meta": map[string]string{"resourceType": "Schema", "location": "/scim/v2/Schemas/" + sch.id},
		})
	}
	writeDiscovery(w, r, all)
}

func (s *Server) handleResourceTypes(w http.ResponseWriter, r *http.Request) {
	var all []any
	for _, sch := range schemas {
		all = append(all, map[string]any{
			"schemas": []string{schemaResourceType}, "id": sch.name, "name": sch.name, "description": sch.description, "endpoint": "/" + sch.name + "s", "schema": sch.id,
			"meta": map[string]string{"resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/" + sch.name},
		})
	}
	writeDiscovery(w, r, all)
}

// writeDiscovery answers with the whole list, or with the one the path names.
func writeDiscovery(w http.ResponseWriter, r *http.Request, all []any) {
	id := r.PathValue("id")
	if id == "" {
		// RFC 7644, 4: a list as any other, but a filter is refused, so that
		// nobody takes the answer for a filtered one.
		if r.URL.Query().Has("filter") {
			writeError(w, http.StatusForbidden, "this list cannot be filtered")
			return
		}
		writeJSON(w, http.StatusOK, listOf(all))
		return
	}
	for _, one := range all {
		if name, _ := one.(map[string]any)["id"].(string); strings.EqualFold(name, id) {
			writeJSON(w, http.StatusOK, one)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not found")
}
