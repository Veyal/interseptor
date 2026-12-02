package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Veyal/interseptor/internal/searchscript"
	"github.com/Veyal/interseptor/internal/store"
)

const (
	flowSearchesSettingKey      = "flow.searches"
	maxFlowSearchBodyBytes      = 64 << 10
	maxFlowScriptCandidates     = 64
	maxFlowScriptTotalBodyBytes = 8 << 20
	maxFlowSearches             = 100
	maxFlowSearchNameBytes      = 128
	maxFlowAnywhereCandidates   = 8000
	maxFlowSearchRequestBytes   = 128 << 10
)

type savedFlowSearch struct {
	Name   string `json:"name"`
	Scope  string `json:"scope"`
	Script string `json:"script,omitempty"`
}

type flowSearchInput struct {
	Name   string `json:"name"`
	Scope  string `json:"scope"`
	Script string `json:"script"`
	FlowID int64  `json:"flowId,omitempty"`
}

func normalizeFlowSearchScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "body", "id":
		return strings.ToLower(strings.TrimSpace(scope))
	default:
		return "anywhere"
	}
}

// SearchScriptRunner evaluates saved-search predicates. The flow-search routes
// accept scripts from callers that are not trusted, and a predicate's memory is
// not bounded inside this process, so cmd wires a runner that evaluates in a
// short-lived worker process (internal/searchworker). A script error comes back
// as the script's own text, as a *searchscript.RunError when it was raised on a
// captured flow; a stopped or failed evaluation is one of the searchscript.Err*
// values.
type SearchScriptRunner interface {
	// Validate reports why source is not a usable predicate, or nil.
	Validate(ctx context.Context, source string) error
	// Match validates source and evaluates it against flows(), one result per
	// flow in order. flows is called at most once, and only when the runner is
	// ready to evaluate, so a search that is waiting holds no flow bodies.
	Match(ctx context.Context, source string, flows func() []searchscript.Flow) ([]bool, error)
}

// searchScripts is the runner in use: SearchScripts, or in-process when unset.
func (h *Hub) searchScripts() SearchScriptRunner {
	if h.SearchScripts != nil {
		return h.SearchScripts
	}
	return searchscript.InProcess{}
}

// errSearchResultCount: a runner answered for a different number of flows than
// it was given.
var errSearchResultCount = fmt.Errorf("%w: wrong number of results", searchscript.ErrWorker)

// writeFlowSearchError answers a failed flow search. Everything is the caller's
// to fix and is a 400 with the error's text, except a search that found no free
// worker (429) and a worker that failed (503, with the reason logged instead of
// shown: it can name local paths).
func writeFlowSearchError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, searchscript.ErrBusy):
		httpErr(w, http.StatusTooManyRequests, searchscript.ErrBusy.Error())
	case errors.Is(err, searchscript.ErrWorker):
		log.Printf("control: flow search: %v", err)
		httpErr(w, http.StatusServiceUnavailable, searchscript.ErrWorker.Error())
	default:
		httpErr(w, http.StatusBadRequest, err.Error())
	}
}

// validSearchScript reports whether source is a usable predicate, answering
// the request when it is not.
func (h *flowAPI) validSearchScript(w http.ResponseWriter, r *http.Request, source string) bool {
	if err := h.searchScripts().Validate(r.Context(), source); err != nil {
		writeFlowSearchError(w, err)
		return false
	}
	return true
}

func (h *flowAPI) listFlowSearches(w http.ResponseWriter, _ *http.Request) {
	searches, err := h.loadFlowSearches()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	out := make([]savedFlowSearch, len(searches))
	for i, search := range searches {
		out[i] = savedFlowSearch{Name: search.Name, Scope: search.Scope}
	}
	writeJSON(w, http.StatusOK, map[string]any{"searches": out})
}

func (h *flowAPI) getFlowSearchSource(w http.ResponseWriter, r *http.Request) {
	search, ok := h.findFlowSearch(w, r.PathValue("name"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, search)
}

func (h *flowAPI) createFlowSearch(w http.ResponseWriter, r *http.Request) {
	h.saveFlowSearch(w, r, http.StatusCreated, "")
}

func (h *flowAPI) updateFlowSearch(w http.ResponseWriter, r *http.Request) {
	h.saveFlowSearch(w, r, http.StatusOK, r.PathValue("name"))
}

func (h *flowAPI) deleteFlowSearch(w http.ResponseWriter, r *http.Request) {
	searches, err := h.loadFlowSearches()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	name := r.PathValue("name")
	kept := searches[:0]
	for _, search := range searches {
		if search.Name != name {
			kept = append(kept, search)
		}
	}
	if len(kept) == len(searches) {
		httpErr(w, http.StatusNotFound, "flow search not found")
		return
	}
	encoded, err := json.Marshal(kept)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if err := h.st.SetSetting(flowSearchesSettingKey, string(encoded)); err != nil {
		httpInternalErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *flowAPI) testFlowSearch(w http.ResponseWriter, r *http.Request) {
	input, ok := decodeFlowSearch(w, r)
	if !ok {
		return
	}
	if input.FlowID != 0 {
		h.testFlowSearchOnFlow(w, r, input)
		return
	}
	if h.validSearchScript(w, r, input.Script) {
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "name": input.Name, "scope": input.Scope, "compiled": true})
	}
}

// testFlowSearchOnFlow checks the script and runs it on one captured flow, in a
// single evaluation. A rejected script is reported before a missing flow.
func (h *flowAPI) testFlowSearchOnFlow(w http.ResponseWriter, r *http.Request, input flowSearchInput) {
	var flow *store.Flow
	var lookupErr error
	matched, err := h.searchScripts().Match(r.Context(), input.Script, func() []searchscript.Flow {
		if flow, lookupErr = h.st.GetFlow(input.FlowID); lookupErr != nil {
			return nil
		}
		budget := int64(maxFlowScriptTotalBodyBytes)
		return []searchscript.Flow{searchScriptFlow(h, flow, &budget)}
	})
	var onFlow *searchscript.RunError
	switch {
	case errors.As(err, &onFlow):
		// The script chose this text and may have put flow content in it.
		httpErr(w, http.StatusBadRequest, "search script execution failed")
	case err != nil:
		writeFlowSearchError(w, err)
	case lookupErr != nil:
		httpNotFoundOrInternal(w, lookupErr, "flow not found")
	case flow == nil || len(matched) != 1:
		writeFlowSearchError(w, errSearchResultCount)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "name": input.Name, "scope": input.Scope, "compiled": true, "flowId": flow.ID, "matched": matched[0]})
	}
}

func (h *flowAPI) saveFlowSearch(w http.ResponseWriter, r *http.Request, status int, pathName string) {
	input, ok := decodeFlowSearch(w, r)
	if !ok || !h.validSearchScript(w, r, input.Script) {
		return
	}
	if pathName != "" {
		input.Name = pathName
	}
	if input.Name == "" || len(input.Name) > maxFlowSearchNameBytes || strings.ContainsAny(input.Name, "/\\") {
		httpErr(w, http.StatusBadRequest, "invalid flow search name")
		return
	}
	searches, err := h.loadFlowSearches()
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	saved := savedFlowSearch{Name: input.Name, Scope: input.Scope, Script: input.Script}
	replaced := false
	for i := range searches {
		if searches[i].Name == saved.Name {
			searches[i] = saved
			replaced = true
			break
		}
	}
	if !replaced {
		if len(searches) >= maxFlowSearches {
			httpErr(w, http.StatusBadRequest, "saved flow search limit reached")
			return
		}
		searches = append(searches, saved)
	}
	encoded, err := json.Marshal(searches)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if err := h.st.SetSetting(flowSearchesSettingKey, string(encoded)); err != nil {
		httpInternalErr(w, err)
		return
	}
	writeJSON(w, status, map[string]any{"name": saved.Name, "scope": saved.Scope})
}

// decodeFlowSearch reads a search definition. The script is not checked here:
// that takes a SearchScriptRunner (see validSearchScript).
func decodeFlowSearch(w http.ResponseWriter, r *http.Request) (flowSearchInput, bool) {
	var input flowSearchInput
	if !decodeLimitedJSONDisallowUnknownFields(w, r, maxFlowSearchRequestBytes, &input) {
		return flowSearchInput{}, false
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Scope = normalizeFlowSearchScope(input.Scope)
	if input.Name == "" || strings.ContainsAny(input.Name, "/\\") {
		httpErr(w, http.StatusBadRequest, "invalid flow search name")
		return flowSearchInput{}, false
	}
	return input, true
}

func (h *flowAPI) loadFlowSearches() ([]savedFlowSearch, error) {
	raw, found, err := h.st.GetSetting(flowSearchesSettingKey)
	if err != nil || !found {
		return nil, err
	}
	var searches []savedFlowSearch
	if err := json.Unmarshal([]byte(raw), &searches); err != nil {
		return nil, fmt.Errorf("decode saved flow searches: %w", err)
	}
	if len(searches) > maxFlowSearches {
		return nil, fmt.Errorf("saved flow search limit exceeded")
	}
	return searches, nil
}

func (h *flowAPI) findFlowSearch(w http.ResponseWriter, name string) (savedFlowSearch, bool) {
	searches, err := h.loadFlowSearches()
	if err != nil {
		httpInternalErr(w, err)
		return savedFlowSearch{}, false
	}
	for _, search := range searches {
		if search.Name == name {
			return search, true
		}
	}
	httpErr(w, http.StatusNotFound, "flow search not found")
	return savedFlowSearch{}, false
}

func (h *flowAPI) applyFlowSearch(r *http.Request, filter *store.FlowFilter) (string, bool, error) {
	filter.SearchScope = normalizeFlowSearchScope(filter.SearchScope)
	if filter.Search == "" && strings.TrimSpace(r.URL.Query().Get("savedSearch")) == "" {
		return "", false, nil
	}
	if savedName := strings.TrimSpace(r.URL.Query().Get("savedSearch")); savedName != "" {
		searches, err := h.loadFlowSearches()
		if err != nil {
			return "", false, err
		}
		for _, saved := range searches {
			if saved.Name == savedName {
				note, err := h.matchFlowScript(r, filter, saved.Script)
				return note, len(filter.FlowIDs) == 0, err
			}
		}
		return "", false, fmt.Errorf("saved flow search not found")
	}
	if filter.SearchScope != "anywhere" {
		return "", false, nil
	}
	rewritten, note, err := h.st.AnywhereSearchFilter(*filter, maxFlowAnywhereCandidates)
	if err != nil {
		return "", false, err
	}
	*filter = rewritten
	return note, false, nil
}

// withSearchMore marks a History page that a capped body scan ended early: the
// page is complete down to searchCursor, older flows were not searched yet, and
// the client continues from searchCursor even though the page is not full.
func withSearchMore(resp map[string]any, truncated bool, bound int64) map[string]any {
	if bound > 0 && !truncated {
		resp["searchMore"] = true
		resp["searchCursor"] = bound
	}
	return resp
}

// withScanStopped marks a History page whose in-scope scan ran out of budget
// before the page was full: every in-scope flow down to searchCursor is listed,
// older flows were not looked at, and the client continues from searchCursor
// (with searchCursorVal as curVal for a non-id sort) even though the page is
// short or empty. It reuses the body-search fields the History client follows.
func withScanStopped(resp map[string]any, scan inScopeScan, sortKey string) map[string]any {
	resp["searchMore"] = true
	resp["searchCursor"] = scan.CursorID
	if store.NormalizeFlowSortKey(sortKey) != "id" {
		resp["searchCursorVal"] = scan.CursorVal
	}
	resp["scanStopped"] = true
	return resp
}

// matchFlowScript narrows filter to the candidate flows the saved script
// accepts. The candidates and their bodies are loaded only once the runner is
// ready, so at most that many searches hold flow bodies at a time.
func (h *flowAPI) matchFlowScript(r *http.Request, filter *store.FlowFilter, source string) (string, error) {
	candidates := *filter
	candidates.Search = ""
	candidates.SearchScope = ""
	candidates.Limit = maxFlowScriptCandidates
	var flows []*store.Flow
	var queryErr error
	matched, err := h.searchScripts().Match(r.Context(), source, func() []searchscript.Flow {
		if flows, queryErr = h.st.QueryFlowsFilter(candidates); queryErr != nil {
			return nil
		}
		return h.searchScriptFlows(flows)
	})
	switch {
	case err != nil:
		return "", err
	case queryErr != nil:
		return "", queryErr
	case len(matched) != len(flows):
		return "", errSearchResultCount
	}
	ids := make([]int64, 0, len(flows))
	for i, flow := range flows {
		if matched[i] {
			ids = append(ids, flow.ID)
		}
	}
	filter.Search = ""
	filter.FlowIDs = ids
	if len(flows) == maxFlowScriptCandidates {
		return fmt.Sprintf("Saved search scanned the latest %d filtered flows.", maxFlowScriptCandidates), nil
	}
	return "", nil
}

// searchScriptFlows is what a predicate sees of flows: their fields and the
// start of each body, within one body budget for all of them.
func (h *flowAPI) searchScriptFlows(flows []*store.Flow) []searchscript.Flow {
	out := make([]searchscript.Flow, 0, len(flows))
	bodyBudget := int64(maxFlowScriptTotalBodyBytes)
	for _, flow := range flows {
		out = append(out, searchScriptFlow(h, flow, &bodyBudget))
	}
	return out
}

func searchScriptFlow(h *flowAPI, flow *store.Flow, bodyBudget *int64) searchscript.Flow {
	return searchscript.Flow{
		Method: flow.Method, Scheme: flow.Scheme, Host: flow.Host, Port: flow.Port, Path: flow.Path,
		Status: flow.Status, Mime: flow.Mime, ReqHeaders: flow.ReqHeaders, ResHeaders: flow.ResHeaders,
		ReqBody: h.boundedFlowBody(flow.ReqBodyHash, bodyBudget), ResBody: h.boundedFlowBody(flow.ResBodyHash, bodyBudget),
	}
}

func (h *flowAPI) boundedFlowBody(hash string, remaining *int64) string {
	if hash == "" || remaining == nil || *remaining <= 0 {
		return ""
	}
	limit := min(int64(maxFlowSearchBodyBytes), *remaining)
	body, err := h.st.OpenBody(hash)
	if err != nil {
		return ""
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return ""
	}
	*remaining -= int64(len(data))
	return string(data)
}
