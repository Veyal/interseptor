package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// ValidFlowColors lists the canonical flow highlight palette in display order.
var ValidFlowColors = []string{"red", "orange", "yellow", "green", "blue", "purple"}

var validFlowColorSet = map[string]struct{}{
	"red":    {},
	"orange": {},
	"yellow": {},
	"green":  {},
	"blue":   {},
	"purple": {},
}

// NormalizeFlowColor trims and lowercases s, returning ("", true) to clear a
// color, ("<palette>", true) when s is in ValidFlowColors, or ("", false)
// when s is unrecognized.
func NormalizeFlowColor(s string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(s))
	if norm == "" {
		return "", true
	}
	_, ok := validFlowColorSet[norm]
	if !ok {
		return "", false
	}
	return norm, true
}

// SetFlowColor sets (or clears, with "") a flow's highlight color. Returns
// sql.ErrNoRows when no flow with id exists.
func (s *Store) SetFlowColor(id int64, color string) error {
	norm, ok := NormalizeFlowColor(color)
	if !ok {
		return fmt.Errorf("invalid flow color %q", color)
	}
	s.waitFlow(id)
	res, err := s.db.Exec(`UPDATE flows SET color=? WHERE id=?`, norm, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// BulkSetFlowColor sets (or clears, with "") the highlight color on every
// existing flow in ids inside a single transaction, returning the number of
// matching rows updated.
func (s *Store) BulkSetFlowColor(ids []int64, color string) (int64, error) {
	norm, ok := NormalizeFlowColor(color)
	if !ok {
		return 0, fmt.Errorf("invalid flow color %q", color)
	}
	ids = uniqueFlowIDs(ids)
	if len(ids) == 0 {
		return 0, nil
	}
	s.syncFlows()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	const chunk = 400
	var changed int64
	for start := 0; start < len(ids); start += chunk {
		part := ids[start:min(start+chunk, len(ids))]
		args := make([]any, 0, len(part)+1)
		args = append(args, norm)
		for _, id := range part {
			args = append(args, id)
		}
		ph := strings.TrimRight(strings.Repeat("?,", len(part)), ",")
		res, err := tx.Exec(`UPDATE flows SET color=? WHERE id IN (`+ph+`)`, args...)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		changed += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}
