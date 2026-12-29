package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
)

// mcpLivePerMinute limits live questions, per caller: each one makes every
// online endpoint collect the sensors it reads, where a cached one only
// reads the database.
const mcpLivePerMinute = 6

// mcpMaxQuestionFields bounds the columns of an answer.
const mcpMaxQuestionFields = 8

// mcpQuestionOps are the comparisons a condition may use.
var mcpQuestionOps = []string{groups.OpEquals, groups.OpNotEquals, groups.OpContains, groups.OpNotContain,
	groups.OpStartsWith, groups.OpEndsWith, groups.OpGT, groups.OpGTE, groups.OpLT, groups.OpLTE, groups.OpExists, groups.OpNotExists}

// mcpQuestionAnswer is what ask_question answers. Agent IDs are left out:
// a fleet-wide tally would be mostly those.
type mcpQuestionAnswer struct {
	Question  string           `json:"question"`
	Fields    []string         `json:"fields"`
	Rows      []mcpQuestionRow `json:"rows"`
	TotalRows int              `json:"total_rows"`
	Truncated bool             `json:"truncated"`
	Matched   int              `json:"endpoints_matched"`
	Reporting int              `json:"endpoints_with_an_answer"`
	Total     int              `json:"endpoints_total"`
	Live      *liveSummary     `json:"live,omitempty"`
}

type mcpQuestionRow struct {
	Values   []string `json:"values"`
	Hostname string   `json:"hostname,omitempty"`
	Count    int      `json:"endpoints,omitempty"`
}

var mcpAskQuestionTool = mcpReadTool("ask_question", "Ask the endpoints a question",
	"Reads up to eight fields across the fleet and answers in one table, like Interact. One field is tallied (each value with how many endpoints have it); several give one row per endpoint. "+
		"Fields are hostname, os, site and the like, or sensor.property such as installed_apps.name, installed_apps.version, services.status or processes.name. "+
		"Narrow it with where. Answers come from the last cached reading unless live is true, which first asks the online endpoints for their processes, services, installed_apps or patches and waits up to 20 seconds; "+
		"endpoints that do not answer in time are answered from the cache, and live says how many did. Use live only when the cache is too old for the question."+mcpDataNote,
	map[string]any{
		"get": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": mcpMaxQuestionFields, "description": "the fields to read, such as installed_apps.name"},
		"where": map[string]any{"type": "array", "description": "conditions an endpoint must meet", "items": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"field", "op"},
			"properties": map[string]any{
				"field": map[string]any{"type": "string"},
				"op":    map[string]any{"type": "string", "enum": mcpQuestionOps},
				"value": map[string]any{"type": "string"},
			}}},
		"match_any": map[string]any{"type": "boolean", "description": "an endpoint needs to meet only one of the conditions, not all"},
		"live":      map[string]any{"type": "boolean", "description": "ask the online endpoints now instead of reading the cache"},
		"limit":     mcpLimitProp("rows"),
	}, []string{"get"}, (*Server).mcpAskQuestion)

func (s *Server) mcpAskQuestion(ctx context.Context, raw json.RawMessage) (any, *mcpError) {
	args := struct {
		Get      []string      `json:"get"`
		Where    []groups.Rule `json:"where"`
		MatchAny bool          `json:"match_any"`
		Live     bool          `json:"live"`
		Limit    int           `json:"limit"`
	}{Limit: mcpDefaultRows}
	if !mcpDecode(raw, &args) {
		return mcpSchemaError(), nil
	}
	if bad, ok := mcpCheckLimit(&args.Limit); !ok {
		return bad, nil
	}
	if len(args.Get) == 0 || len(args.Get) > mcpMaxQuestionFields {
		return mcpToolError(fmt.Sprintf("get needs 1 to %d fields", mcpMaxQuestionFields)), nil
	}
	if problem, err := s.mcpQuestionProblem(ctx, args.Get, args.Where); err != nil {
		return s.mcpRouteFailure("ask_question", &mcpRouteError{http.StatusInternalServerError, err.Error()})
	} else if problem != "" {
		return mcpToolError(problem), nil
	}
	req := questionRequest{Get: args.Get, Where: args.Where, MatchAll: !args.MatchAny}
	// Only a question that will reach endpoints uses a live one up.
	if args.Live && len(liveSensorsFor(args.Get, args.Where)) > 0 {
		req.Live = true
		if wait := s.mcpCalls.take("live "+mcpCaller(ctx), mcpLivePerMinute, time.Now()); wait > 0 {
			return mcpToolError(fmt.Sprintf("over the limit of %d live questions a minute; no endpoint was asked. Wait %d seconds, or ask without live.",
				mcpLivePerMinute, int(math.Ceil(wait.Seconds())))), nil
		}
	}
	var res questionResult
	if e := s.mcpRoute(ctx, http.MethodPost, "/api/interact/ask", nil, req, &res); e != nil {
		return s.mcpRouteFailure("ask_question", e)
	}
	out := mcpQuestionAnswer{Question: res.Text, Fields: res.Get, Rows: []mcpQuestionRow{}, TotalRows: len(res.Rows),
		Matched: res.Matched, Reporting: res.Reporting, Total: res.Total, Live: res.Live}
	for _, row := range res.Rows {
		if len(out.Rows) == args.Limit {
			out.Truncated = true
			break
		}
		r := mcpQuestionRow{Hostname: row.Hostname}
		if res.Counting {
			r.Count = row.Count
		}
		for _, v := range row.Values {
			r.Values = append(r.Values, clip(v, 500))
		}
		out.Rows = append(out.Rows, r)
	}
	return mcpToolResult(out)
}

// mcpQuestionProblem says what is wrong with a question's fields, or "".
// Interact answers a field nobody reports with "no result", which a person
// sees is a typo and a model reports as a finding.
func (s *Server) mcpQuestionProblem(ctx context.Context, get []string, where []groups.Rule) (string, error) {
	specs, err := s.questionFields(ctx)
	if err != nil {
		return "", err
	}
	fields := []string{}
	for _, item := range get {
		field, filters, err := splitGetFilter(item)
		if err != nil {
			return err.Error(), nil
		}
		fields = append(fields, field)
		where = append(slices.Clip(where), filters...)
	}
	for _, r := range where {
		if !slices.Contains(mcpQuestionOps, r.Op) {
			return fmt.Sprintf("op %q is not one of %s", clip(r.Op, 60), strings.Join(mcpQuestionOps, ", ")), nil
		}
		fields = append(fields, r.Field)
	}
	for _, field := range fields {
		if strings.HasPrefix(field, "attr.") || slices.ContainsFunc(specs, func(f groups.FieldSpec) bool { return f.Field == field }) {
			continue
		}
		// The sensor's own fields when it has any, or else the plain ones and
		// the sensors to choose from.
		sensor, _, _ := strings.Cut(field, ".")
		var same, all []string
		for _, f := range specs {
			name, _, _ := strings.Cut(f.Field, ".")
			if name == sensor {
				same = append(same, f.Field)
			}
			if name != f.Field {
				name += ".*"
			}
			if !slices.Contains(all, name) {
				all = append(all, name)
			}
		}
		if len(same) == 0 {
			same = all
		}
		return fmt.Sprintf("unknown field %q; choose from %s", clip(field, 100), strings.Join(same, ", ")), nil
	}
	return "", nil
}
