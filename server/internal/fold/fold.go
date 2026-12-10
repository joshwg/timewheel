// Package fold compares text the way people read it: case ignored, by full
// Unicode case folding ("Straße" matches "STRASSE", "École" matches
// "école"), and composed or decomposed accents alike. Text is always kept
// as typed; only comparisons fold it. Task titles and notes, recipe
// titles, and recipe book names and descriptions are compared this way.
//
// SQLite's NOCASE and LIKE ignore case only for A to Z, so queries use
// the fold() SQL function the store registers instead.
package fold

import (
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Key is the form text is compared in: trimmed, composed and case folded.
// Two titles are the same when their keys are equal.
func Key(s string) string {
	// A Caser keeps state, so each call gets its own.
	return cases.Fold().String(norm.NFC.String(strings.TrimSpace(s)))
}

// Equal reports whether a and b are the same text, case ignored.
func Equal(a, b string) bool { return Key(a) == Key(b) }

// Contains reports whether s contains q, case ignored (always, for an
// empty q).
func Contains(s, q string) bool { return strings.Contains(Key(s), Key(q)) }
