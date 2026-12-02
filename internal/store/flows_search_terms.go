package store

import (
	"slices"
	"strings"
	"unicode"
)

// SplitSearchTerms separates positive search tokens from excluded "-term" tokens
// while preserving each positive token (including quoted phrases) separately so
// callers can AND multiple words across surfaces. Double quotes group a term that
// contains spaces or a leading literal dash ("-admin"), while a "-" before an
// opening quote (-"image/png") excludes that phrase.
func SplitSearchTerms(input string) (positive []string, exclude []string) {
	for _, tok := range searchTokens(input) {
		term, isExcl := excludedToken(tok)
		if isExcl {
			if term != "" && !slices.Contains(exclude, term) {
				exclude = append(exclude, term)
			}
			continue
		}
		if strings.TrimSpace(tok.text) == "" {
			continue
		}
		positive = append(positive, tok.text)
	}
	return positive, exclude
}

// SplitNegativeSearch separates the excluded terms of a History search from the
// terms that must match, rejoining positive tokens with one space for callers
// that treat the positive part as a single string.
func SplitNegativeSearch(input string) (positive string, exclude []string) {
	keep, exclude := SplitSearchTerms(input)
	return strings.Join(keep, " "), exclude
}

type searchToken struct {
	text       string
	canExclude bool
	hadQuote   bool
}

// searchTokens splits on unquoted whitespace, dropping the quotes that grouped a
// term. An unterminated quote keeps the rest of the input as one term.
func searchTokens(input string) []searchToken {
	var (
		tokens     []searchToken
		current    strings.Builder
		quoted     bool
		hadQuote   bool
		canExclude bool
		started    bool
	)
	flush := func() {
		if started {
			tokens = append(tokens, searchToken{
				text:       current.String(),
				canExclude: canExclude,
				hadQuote:   hadQuote,
			})
			current.Reset()
			hadQuote = false
			canExclude = false
			started = false
		}
	}
	for _, r := range input {
		switch {
		case r == '"':
			if !started {
				started = true
				canExclude = false
			}
			hadQuote = true
			quoted = !quoted
		case !quoted && unicode.IsSpace(r):
			flush()
		default:
			if !started {
				started = true
				canExclude = true
			}
			current.WriteRune(r)
		}
	}
	flush()
	return tokens
}

// excludedToken reports whether tok is a "-" exclusion and returns its lower-cased term.
func excludedToken(tok searchToken) (string, bool) {
	if !tok.canExclude || !strings.HasPrefix(tok.text, "-") {
		return "", false
	}
	if len(tok.text) == 1 && !tok.hadQuote {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(tok.text[1:])), true
}
