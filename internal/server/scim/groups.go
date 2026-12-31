package scim

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	filter := r.URL.Query().Get("filter")
	if group, member, ok := parseMemberFilter(filter); ok {
		s.listGroupIfMember(w, r, group, member)
		return
	}
	attr, value, ok := parseEqFilter(filter, "displayName", "externalId")
	if !ok {
		writeError(w, http.StatusBadRequest, `unsupported filter: use displayName eq "...", externalId eq "..." or id eq "..." and members eq "..."`)
		return
	}
	startIndex, count := paginationParams(r)

	groups, total, err := s.store.ListSCIMGroups(r.Context(), attr, value, startIndex-1, count)
	if err != nil {
		s.logger.Error("scim list groups failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	resources := make([]any, len(groups))
	for i, g := range groups {
		resources[i] = groupToResource(g)
	}
	writeJSON(w, http.StatusOK, listResponse{
		Schemas: []string{schemaListResponse}, TotalResults: total, StartIndex: startIndex, ItemsPerPage: len(resources), Resources: resources,
	})
}

// listGroupIfMember answers with the group when the user is in it, and with an
// empty list otherwise. The members are left out: the question was about one.
func (s *Server) listGroupIfMember(w http.ResponseWriter, r *http.Request, groupID, userID string) {
	g, err := s.scimGroup(r.Context(), groupID)
	if err != nil {
		s.logger.Error("scim get group failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	found := []any{}
	if g != nil && slices.Contains(g.MemberIDs, userID) {
		g.MemberIDs = nil
		found = append(found, groupToResource(*g))
	}
	writeJSON(w, http.StatusOK, listOf(found))
}

func groupToResource(g store.Group) groupResource {
	r := groupResource{
		Schemas:     []string{schemaGroup},
		ID:          g.ID,
		ExternalID:  g.ExternalID,
		DisplayName: g.DisplayName,
		Meta:        meta{ResourceType: "Group", Created: g.CreatedAt, LastModified: g.UpdatedAt},
	}
	for _, uid := range g.MemberIDs {
		r.Members = append(r.Members, groupMember{Value: uid})
	}
	return r
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var req groupResource
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.DisplayName == "" {
		writeError(w, http.StatusBadRequest, "displayName is required")
		return
	}

	existing, _, err := s.store.ListGroups(r.Context(), req.DisplayName, 0, 1)
	if err != nil {
		s.logger.Error("scim find group failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(existing) == 1 && !existing[0].SCIMManaged {
		writeError(w, http.StatusConflict, "displayName is already taken by a group SCIM does not manage")
		return
	}

	// Before the group exists, so that a failure here leaves nothing behind.
	var members []string
	for _, m := range req.Members {
		members = append(members, m.Value)
	}
	if members, err = s.scimMembers(r.Context(), members); err != nil {
		s.logger.Error("scim look up group members failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	var g *store.Group
	status := http.StatusCreated
	if len(existing) == 1 {
		// Created again by a provider that lost track of it, or that retries.
		// It takes the answer for "stored as sent", so what it sends is
		// stored; what it leaves out is kept.
		g, status = &existing[0], http.StatusOK
		if req.ExternalID != "" && req.ExternalID != g.ExternalID {
			if err := s.store.SetGroupExternalID(r.Context(), g.ID, req.ExternalID); err != nil {
				s.writeSaveError(w, "scim change group external id failed", err)
				return
			}
			g.ExternalID = req.ExternalID
		}
	} else {
		g, err = s.store.CreateGroup(r.Context(), idgen.New("grp-"), req.ExternalID, req.DisplayName)
		if err == nil {
			err = s.store.MarkGroupSCIMManaged(r.Context(), g.ID)
		}
		if err != nil {
			s.writeSaveError(w, "scim create group failed", err)
			return
		}
		s.logger.Info("scim group created", "display_name", g.DisplayName, "external_id", g.ExternalID)
	}
	if len(members) > 0 {
		// Answered as a failure, so that the provider sends it again.
		if err := s.store.ReplaceGroupMembers(r.Context(), g.ID, members); err != nil {
			s.logger.Error("scim store group members failed", "error", err, "group_id", g.ID)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		g.MemberIDs = members
	}
	writeJSON(w, status, groupToResource(*g))
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.scimGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		s.logger.Error("scim get group failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if g == nil {
		writeError(w, http.StatusNotFound, "group not found")
		return
	}
	writeJSON(w, http.StatusOK, groupToResource(*g))
}

func (s *Server) handleReplaceGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMGroup(w, r) {
		return
	}
	var req groupResource
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.DisplayName == "" {
		writeError(w, http.StatusBadRequest, "displayName is required")
		return
	}
	id := r.PathValue("id")
	var memberIDs []string
	for _, m := range req.Members {
		memberIDs = append(memberIDs, m.Value)
	}
	memberIDs, err := s.scimMembers(r.Context(), memberIDs)
	if err != nil {
		s.logger.Error("scim look up group members failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// As for a user, one left out is kept.
	if req.ExternalID != "" {
		if err := s.store.SetGroupExternalID(r.Context(), id, req.ExternalID); err != nil {
			s.writeSaveError(w, "scim replace group failed", err)
			return
		}
	}
	g, err := s.store.RenameGroup(r.Context(), id, req.DisplayName)
	if err != nil {
		s.writeSaveError(w, "scim replace group failed", err)
		return
	}
	if g == nil {
		writeError(w, http.StatusNotFound, "group not found")
		return
	}
	if err := s.store.ReplaceGroupMembers(r.Context(), id, memberIDs); err != nil {
		s.logger.Error("scim replace group members failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	g.MemberIDs = memberIDs
	writeJSON(w, http.StatusOK, groupToResource(*g))
}

var memberRemoveFilterRE = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

// handlePatchGroup handles what real IdP group-sync clients send: add, remove
// and replace of members with a list of {"value":"<user-id>"}, and
// {"op":"remove","path":"members[value eq \"<user-id>\"]"} (a single
// member's removal, addressed via a filter expression in the path itself:
// the one SCIM PATCH path-filter shape implemented here).
func (s *Server) handlePatchGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMGroup(w, r) {
		return
	}
	var req patchOp
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")

	ops, err := req.changes(groupSchemaPrefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, op := range ops {
		switch {
		case strings.HasPrefix(strings.ToLower(op.Path), "members"):
			ids, all := extractMemberValues(op.Value)
			switch m := memberRemoveFilterRE.FindStringSubmatch(op.Path); {
			case m != nil && op.Op == "remove":
				ids = []string{m[1]}
			case op.Path == "members" && op.Op == "remove" && op.Value == nil:
				if ids, err = s.store.ListGroupMemberIDs(r.Context(), id); err != nil {
					s.logger.Error("scim list group members failed", "error", err)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
			case op.Path != "members" || !all:
				// Refused, not skipped: what cannot be read may be the
				// removal of somebody's access.
				writeError(w, http.StatusBadRequest, "unsupported change of members")
				return
			}
			if err := s.changeMembers(r.Context(), id, op.Op, ids); err != nil {
				s.logger.Error("scim change group members failed", "op", op.Op, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		case op.Path == "displayName" && op.Op != "remove":
			name, _ := op.Value.(string)
			if name == "" {
				writeError(w, http.StatusBadRequest, "displayName must be text and cannot be empty")
				return
			}
			if _, err := s.store.RenameGroup(r.Context(), id, name); err != nil {
				s.writeSaveError(w, "scim rename group failed", err)
				return
			}
		case op.Path == "externalId":
			ext, ok := op.Value.(string)
			if op.Op == "remove" {
				ext = ""
			} else if !ok {
				writeError(w, http.StatusBadRequest, "externalId must be text")
				return
			}
			if err := s.store.SetGroupExternalID(r.Context(), id, ext); err != nil {
				s.writeSaveError(w, "scim change group external id failed", err)
				return
			}
		default:
			s.logger.Debug("scim patch group: unsupported op ignored", "op", op.Op, "path", op.Path)
		}
	}

	g, err := s.store.GetGroup(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if g == nil {
		writeError(w, http.StatusNotFound, "group not found")
		return
	}
	writeJSON(w, http.StatusOK, groupToResource(*g))
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMGroup(w, r) {
		return
	}
	if err := s.store.DeleteGroup(r.Context(), r.PathValue("id")); err != nil {
		s.logger.Error("scim delete group failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) changeMembers(ctx context.Context, groupID, op string, ids []string) error {
	if op != "remove" {
		var err error
		if ids, err = s.scimMembers(ctx, ids); err != nil {
			return err
		}
	}
	switch op {
	case "replace":
		return s.store.ReplaceGroupMembers(ctx, groupID, ids)
	case "add":
		for _, uid := range ids {
			if err := s.store.AddGroupMember(ctx, groupID, uid); err != nil {
				return err
			}
		}
	case "remove":
		for _, uid := range ids {
			if err := s.store.RemoveGroupMember(ctx, groupID, uid); err != nil {
				return err
			}
		}
	}
	return nil
}

// extractMemberValues reads the user IDs of a members value, a list or a single
// entry, and reports whether all of it could be read.
func extractMemberValues(v any) (ids []string, all bool) {
	arr, ok := v.([]any)
	if !ok {
		arr = []any{v}
	}
	for _, item := range arr {
		obj, _ := item.(map[string]any)
		id, _ := obj["value"].(string)
		if id == "" {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}
