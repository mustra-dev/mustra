package scim

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func toUserResource(u store.User) userResource {
	r := userResource{
		Schemas:     []string{schemaUser},
		ID:          u.ID,
		ExternalID:  u.ExternalID,
		UserName:    u.Username,
		DisplayName: u.DisplayName,
		Active:      u.Active,
		Meta:        meta{ResourceType: "User", Created: u.CreatedAt, LastModified: u.UpdatedAt},
	}
	if u.DisplayName != "" {
		r.Name = &name{Formatted: u.DisplayName}
	}
	if u.Email != "" {
		r.Emails = []email{{Value: u.Email, Primary: true}}
	}
	return r
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	attr, value, ok := parseEqFilter(r.URL.Query().Get("filter"), "userName", "externalId")
	if !ok {
		writeError(w, http.StatusBadRequest, `unsupported filter: use userName eq "..." or externalId eq "..."`)
		return
	}
	startIndex, count := paginationParams(r)

	users, total, err := s.store.ListSCIMUsers(r.Context(), attr, value, startIndex-1, count)
	if err != nil {
		s.logger.Error("scim list users failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	resources := make([]any, len(users))
	for i, u := range users {
		resources[i] = toUserResource(u)
	}
	writeJSON(w, http.StatusOK, listResponse{
		Schemas: []string{schemaListResponse}, TotalResults: total, StartIndex: startIndex, ItemsPerPage: len(resources), Resources: resources,
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		userResource
		Active *bool `json:"active"` // nil when the create does not say
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req := body.userResource
	req.Active = body.Active != nil && *body.Active
	if req.UserName == "" {
		writeError(w, http.StatusBadRequest, "userName is required")
		return
	}

	// Authentik's SCIM provider checks existence with a filter GET before
	// creating; honor that here too so a create retried after a prior
	// partial failure doesn't error out on a duplicate username.
	existing, err := s.store.FindUserByUsernameFold(r.Context(), req.UserName)
	if err != nil {
		s.logger.Error("scim find user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing != nil {
		// Only a SCIM account is handed back. A local account with the same
		// name stays invisible: returning it gave the IdP its id, and with
		// it the ability to PATCH or DELETE it.
		if existing.Source == "scim" && !existing.IsAdmin {
			if existing.Active && body.Active != nil && !*body.Active {
				// Success would tell the provider that the account is now
				// inactive. A create changes no account in use, so it is the
				// duplicate RFC 7644 (3.3) has a 409 for, and the provider
				// deactivates the one it then finds.
				writeJSON(w, http.StatusConflict, scimError{
					Schemas: []string{schemaError}, Status: httpStatusText(http.StatusConflict), ScimType: "uniqueness",
					Detail: "userName belongs to an active account; to deactivate it, change that account with PATCH or PUT",
				})
				return
			}
			if !existing.Active && req.Active {
				if !s.signOut(w, r, existing.ID) { // left by a server before 1.42.0
					return
				}
				// Assigned again at the identity provider, which created the
				// account instead of looking for the one it had deactivated.
				u, err := s.store.ChangeSCIMUser(r.Context(), existing.ID, reactivation(req))
				if err != nil {
					s.writeSaveError(w, "scim reactivate user failed", err)
					return
				}
				if u != nil {
					s.logger.Info("scim user reactivated", "username", u.Username, "external_id", u.ExternalID)
					existing = u
				}
			}
			writeJSON(w, http.StatusOK, toUserResource(*existing))
			return
		}
		writeError(w, http.StatusConflict, "userName is already taken by an account SCIM does not manage")
		return
	}

	email := emailValue(req.Emails)
	displayName := req.DisplayName
	if displayName == "" && req.Name != nil {
		displayName = req.Name.text()
	}
	// Real IdP provisioning clients (Authentik included) always send
	// "active" explicitly on create, so trusting Go's JSON zero-value here
	// (false if omitted) rather than defaulting to true is the safer
	// reading: an omitted-and-defaulted-true user would be created active
	// when the IdP may have meant the opposite.
	u, err := s.store.CreateSCIMUser(r.Context(), userID(), req.ExternalID, req.UserName, email, displayName, req.Active)
	if err != nil {
		s.writeSaveError(w, "scim create user failed", err)
		return
	}
	s.logger.Info("scim user created", "username", u.Username, "external_id", u.ExternalID)
	writeJSON(w, http.StatusCreated, toUserResource(*u))
}

// reactivation is what a create changes of the inactive account it names:
// what it sends, and nothing it leaves out.
func reactivation(req userResource) store.SCIMUserChange {
	given := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	display := req.DisplayName
	if display == "" && req.Name != nil {
		display = req.Name.text()
	}
	return store.SCIMUserChange{Active: &req.Active, ExternalID: given(req.ExternalID), Email: given(emailValue(req.Emails)), DisplayName: given(display)}
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.scimUser(r.Context(), r.PathValue("id"))
	if err != nil {
		s.logger.Error("scim get user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	writeJSON(w, http.StatusOK, toUserResource(*u))
}

func (s *Server) handleReplaceUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMUser(w, r) {
		return
	}
	var req userResource
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.UserName == "" {
		writeError(w, http.StatusBadRequest, "userName is required")
		return
	}
	email := emailValue(req.Emails)
	displayName := req.DisplayName
	if displayName == "" && req.Name != nil {
		displayName = req.Name.text()
	}
	u, err := s.store.ReplaceSCIMUser(r.Context(), r.PathValue("id"), req.ExternalID, req.UserName, email, displayName, req.Active)
	if err != nil {
		s.writeSaveError(w, "scim replace user failed", err)
		return
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !u.Active && !s.signOut(w, r, u.ID) {
		return
	}
	writeJSON(w, http.StatusOK, toUserResource(*u))
}

// signOut ends the sessions of an account the identity provider deactivated:
// kept, they would work again once it is reactivated. It answers a failure,
// so that the provider sends the change again.
func (s *Server) signOut(w http.ResponseWriter, r *http.Request, id string) bool {
	if err := s.store.DeleteSessionsForUser(r.Context(), id); err != nil {
		s.logger.Error("scim sign out failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	return true
}

// workEmailRE is the path of one address as Entra ID and Okta spell it. An
// account keeps a single address here, so other types are left alone.
var workEmailRE = regexp.MustCompile(`(?i)^emails\[(?:type eq "work"|primary eq "?true"?)\](?:\.value)?$`)

// userChanges reads the operations on a user. What an identity provider sends
// besides these attributes is skipped, since they commonly mix them in one
// request; one of these that cannot be read refuses the request.
func userChanges(ops []patchOperation) (store.SCIMUserChange, error) {
	var c store.SCIMUserChange
	var formatted *string
	for _, op := range ops {
		text := func() (*string, error) {
			v, ok := op.Value.(string)
			if op.Op == "remove" {
				v, ok = "", true
			}
			if !ok {
				return nil, fmt.Errorf("%s must be text", op.Path)
			}
			return &v, nil
		}
		var err error
		switch {
		case op.Path == "active":
			active, ok := boolValue(op.Value)
			if !ok || op.Op == "remove" {
				return c, errors.New("active must be set to true or false")
			}
			c.Active = &active
		case op.Path == "userName":
			if c.Username, err = text(); err == nil && *c.Username == "" {
				err = errors.New("userName cannot be empty")
			}
		case op.Path == "displayName":
			c.DisplayName, err = text()
		case op.Path == "externalId":
			c.ExternalID, err = text()
		case op.Path == "name.formatted":
			formatted, err = text()
		case op.Path == "name":
			if n, _ := op.Value.(map[string]any); n != nil {
				var parts name
				parts.Formatted, _ = n["formatted"].(string)
				parts.GivenName, _ = n["givenName"].(string)
				parts.FamilyName, _ = n["familyName"].(string)
				if v := parts.text(); v != "" {
					formatted = &v
				}
			}
		case workEmailRE.MatchString(op.Path):
			c.Email, err = text()
		case op.Path == "emails":
			var emails []email
			if op.Op != "remove" {
				raw, _ := json.Marshal(op.Value)
				if json.Unmarshal(raw, &emails) != nil {
					return c, errors.New("emails must be a list of addresses")
				}
			}
			v := emailValue(emails)
			c.Email = &v
		}
		if err != nil {
			return c, err
		}
	}
	// As when the account is created: the display name wins.
	if c.DisplayName == nil {
		c.DisplayName = formatted
	}
	return c, nil
}

// handlePatchUser changes the attributes a PATCH names: "active"
// (deprovisioning), the user name, display name, address and external ID.
func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMUser(w, r) {
		return
	}
	var req patchOp
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	id := r.PathValue("id")
	ops, err := req.changes(userSchemaPrefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	change, err := userChanges(ops)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.store.ChangeSCIMUser(r.Context(), id, change)
	if err != nil {
		s.writeSaveError(w, "scim patch user failed", err)
		return
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if !u.Active && !s.signOut(w, r, id) {
		return
	}
	writeJSON(w, http.StatusOK, toUserResource(*u))
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireSCIMUser(w, r) {
		return
	}
	if err := s.store.DeleteUser(r.Context(), r.PathValue("id")); err != nil {
		s.logger.Error("scim delete user failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func paginationParams(r *http.Request) (startIndex, count int) {
	startIndex = 1
	count = 100
	if v := r.URL.Query().Get("startIndex"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			startIndex = n
		}
	}
	if v := r.URL.Query().Get("count"); v != "" {
		// Zero asks for the total alone, and less than zero is read as zero
		// (RFC 7644, 3.4.2.4).
		if n, err := strconv.Atoi(v); err == nil {
			count = max(n, 0)
		}
	}
	if count > maxSCIMPage {
		count = maxSCIMPage
	}
	return startIndex, count
}

func userID() string { return idgen.New("usr-scim-") }
