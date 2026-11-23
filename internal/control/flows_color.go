package control

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Veyal/interseptor/internal/store"
)

func parseFlowColorFilter(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			norm, ok := store.NormalizeFlowColor(trimmed)
			if !ok || norm == "" {
				return nil, fmt.Errorf("invalid flow color %q", trimmed)
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out, nil
}

func uniqueFlowColorIDs(ids []int64) []int64 {
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// setFlowColor sets or clears a single flow's highlight color.
func (h *flowAPI) setFlowColor(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		httpErr(w, http.StatusBadRequest, "bad id")
		return
	}
	var in struct {
		Color string `json:"color"`
	}
	if !decodeLimitedJSON(w, r, maxFlowMetadataRequestBytes, &in) {
		return
	}
	norm, ok := store.NormalizeFlowColor(in.Color)
	if !ok {
		httpErr(w, http.StatusBadRequest, fmt.Sprintf("invalid flow color %q", in.Color))
		return
	}
	if err := h.st.SetFlowColor(id, norm); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			httpErr(w, http.StatusNotFound, "flow not found")
			return
		}
		httpInternalErr(w, err)
		return
	}
	h.broadcast(map[string]any{"type": "flow.color", "id": id, "color": norm})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "color": norm})
}

// setFlowColorBulk sets or clears a highlight color across many flows.
func (h *flowAPI) setFlowColorBulk(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs   []int64 `json:"ids"`
		Color string  `json:"color"`
	}
	if !decodeLimitedJSON(w, r, maxBulkRequestBytes, &in) {
		return
	}
	if len(in.IDs) == 0 {
		httpErr(w, http.StatusBadRequest, "ids required")
		return
	}
	if len(in.IDs) > maxBulkItems {
		httpErr(w, http.StatusBadRequest, "too many ids")
		return
	}
	norm, ok := store.NormalizeFlowColor(in.Color)
	if !ok {
		httpErr(w, http.StatusBadRequest, fmt.Sprintf("invalid flow color %q", in.Color))
		return
	}
	ids := uniqueFlowColorIDs(in.IDs)
	changed, err := h.st.BulkSetFlowColor(ids, norm)
	if err != nil {
		httpInternalErr(w, err)
		return
	}
	if changed > 0 {
		h.broadcast(map[string]any{"type": "flow.color", "ids": ids, "color": norm})
	}
	writeJSON(w, http.StatusOK, map[string]any{"changed": changed, "color": norm})
}
