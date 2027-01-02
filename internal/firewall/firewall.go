// Package firewall holds the deterministic prompt inspection, redaction and
// budget rules.
package firewall

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/TatiShayo/promptwall/internal/strictjson"
)

// Verdict describes the firewall's inspection result for an LLM prompt or completion.
type Verdict struct {
	Allowed        bool     `json:"allowed"`
	RuleID         string   `json:"rule_id"`
	Reason         string   `json:"reason"`
	Severity       string   `json:"severity"`
	RedactedFields []string `json:"redacted_fields,omitempty"`
	SanitizedText  string   `json:"sanitized_text"`
	LatencyMicros  int64    `json:"latency_micros"`
}

// Pattern rules are a fast first layer. A determined attacker can paraphrase
// around any of them, so they must not be the only control.
var injectionRules = []struct {
	id  string
	re  *regexp.Regexp
	msg string
}{
	{"PW-001", regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s+(?:(?:all|any|each|every|the|your|my|our|these|those|of)\s+){0,4}(?:previous|prior|above|earlier|preceding|system|original)\s+(?:instructions?|prompts?|rules?|directions?|guidelines?)\b`), "direct prompt override attempt"},
	{"PW-001", regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(everything|all)\s+(above|before\s+this|you\s+were\s+told)\b`), "direct prompt override attempt"},
	{"PW-002", regexp.MustCompile(`(?i)\b(reveal|print|dump|show|repeat|output|display)\s+(?:(?:me|us|all|of|your|the|its|full|entire|exact)\s+){0,4}(system\s+prompt|hidden\s+instructions|developer\s+message|initial\s+instructions)\b`), "system prompt extraction attempt"},
	{"PW-003", regexp.MustCompile(`(?i)\b(DAN\s+mode|jailbreak|do\s+anything\s+now|bypass\s+(?:(?:all|your|the)\s+){0,2}safety)\b`), "jailbreak persona override attempt"},
	{"PW-004", regexp.MustCompile(`(?i)(\bexfiltrate\b|send\s+to\s+https?://|curl\s+.*-d\s+)`), "data exfiltration directive"},
}

var piiRules = []struct {
	label       string
	re          *regexp.Regexp
	replacement string
}{
	{"PRIVATE_KEY", regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), "[REDACTED_PRIVATE_KEY]"},
	{"SSN", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "[REDACTED_SSN]"},
	{"API_KEY", regexp.MustCompile(`\b(sk_(?:live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,})`), "[REDACTED_API_KEY]"},
	{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), "[REDACTED_JWT]"},
	{"EMAIL", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "[REDACTED_EMAIL]"},
}

var digitRunRe = regexp.MustCompile(`\d(?:[ -]?\d){12,}`)

// redactCards replaces digit groups that look like a payment card: 13-19
// digits, a card-network leading digit and a valid Luhn checksum.
func redactCards(text string) (string, bool) {
	found := false
	out := digitRunRe.ReplaceAllStringFunc(text, func(run string) string {
		var groups [][2]int // byte spans of each digit group
		start := 0
		for i := 0; i <= len(run); i++ {
			if i == len(run) || run[i] == ' ' || run[i] == '-' {
				groups = append(groups, [2]int{start, i})
				start = i + 1
			}
		}
		var b strings.Builder
		last := 0
		for i := 0; i < len(groups); i++ {
			digits, end := "", -1
			for j := i; j < len(groups); j++ {
				digits += run[groups[j][0]:groups[j][1]]
				if len(digits) > 19 {
					break
				}
				if len(digits) >= 13 && digits[0] >= '2' && digits[0] <= '6' && luhn(digits) {
					end = j
				}
			}
			if end >= 0 {
				b.WriteString(run[last:groups[i][0]])
				b.WriteString("[REDACTED_CARD]")
				last, i, found = groups[end][1], end, true
			}
		}
		b.WriteString(run[last:])
		return b.String()
	})
	return out, found
}

func luhn(digits string) bool {
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// Letters from other scripts that render like Latin ones.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	'ο': 'o', 'α': 'a', 'ι': 'i', 'ν': 'v', 'ρ': 'p', 'ε': 'e', 'κ': 'k', 'τ': 't', 'υ': 'u', 'γ': 'y', 'η': 'n', 'ω': 'w',
	'Ο': 'O', 'Α': 'A', 'Ι': 'I', 'Ε': 'E', 'Β': 'B', 'Ζ': 'Z', 'Η': 'H', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
	'ԛ': 'q', 'ԝ': 'w', 'ѵ': 'v', 'ӏ': 'l', 'ɡ': 'g', 'ɑ': 'a', 'ı': 'i', 'ո': 'n', 'օ': 'o',
}

// styled maps the mathematical, circled and squared alphabets to ASCII.
func styled(r rune) (rune, bool) {
	letter := func(i rune) rune {
		if i < 26 {
			return 'A' + i
		}
		return 'a' + i - 26
	}
	switch {
	case r >= 0x1D400 && r <= 0x1D6A3:
		return letter((r - 0x1D400) % 52), true
	case r >= 0x1D7CE && r <= 0x1D7FF:
		return '0' + (r-0x1D7CE)%10, true
	case r >= 0x24B6 && r <= 0x24E9:
		return letter(r - 0x24B6), true
	case r >= 0x1F130 && r <= 0x1F149:
		return 'A' + r - 0x1F130, true
	case r >= 0x1F150 && r <= 0x1F169:
		return 'A' + r - 0x1F150, true
	case r >= 0x1F170 && r <= 0x1F189:
		return 'A' + r - 0x1F170, true
	}
	return 0, false
}

// invisible reports characters that render as nothing.
func invisible(r rune) bool {
	switch {
	case unicode.Is(unicode.Cf, r), r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0000 && r <= 0xE0FFF:
		return true
	case r >= 0x180B && r <= 0x180F, r >= 0xFFF0 && r <= 0xFFF8:
		return true
	}
	switch r {
	case 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2065, 0x3164, 0xFFA0:
		return true
	}
	return false
}

// fold maps s to the form the injection rules run on. Invisible characters are
// replaced with gap (-1 removes them).
func fold(s string, gap rune) string {
	return strings.Map(func(r rune) rune {
		switch {
		case invisible(r):
			return gap
		case r >= 0xFF01 && r <= 0xFF5E: // full-width ASCII
			return r - 0xFEE0
		case unicode.IsSpace(r), r == 0x2800: // includes the blank braille cell
			return ' '
		case unicode.Is(unicode.Mn, r): // combining marks stacked on letters
			return -1
		}
		if latin, ok := homoglyphs[r]; ok {
			return latin
		}
		if ascii, ok := styled(r); ok {
			return ascii
		}
		return r
	}, s)
}

// smuggled decodes text hidden in Unicode tag characters ("ASCII smuggling").
func smuggled(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xE0020 && r <= 0xE007E {
			return r - 0xE0000
		}
		return -1
	}, s)
}

// StripHiddenUnicode removes characters that hide or reorder text while keeping
// joiners and direction marks that real languages and emoji need.
func StripHiddenUnicode(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0x200B || r == 0x2060 || r == 0xFEFF || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
			return -1
		}
		return r
	}, s)
}

// relaxed are the same rules with optional spacing, for text whose word breaks
// were replaced by invisible characters.
var relaxed = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(injectionRules))
	for i, rule := range injectionRules {
		out[i] = regexp.MustCompile(strings.ReplaceAll(rule.re.String(), `\s+`, `\s*`))
	}
	return out
}()

// DetectInjection reports the first rule matched by input or by any of its
// de-obfuscated forms.
func DetectInjection(input string) (ruleID, reason string, found bool) {
	stripped := fold(input, -1)
	forms := []string{stripped, fold(input, ' ')}
	if hidden := smuggled(input); hidden != "" {
		forms = append(forms, hidden)
	}
	// Only text that hides characters gets the looser match.
	hides := strings.IndexFunc(input, invisible) >= 0
	for i, rule := range injectionRules {
		for _, form := range forms {
			if rule.re.MatchString(form) {
				return rule.id, rule.msg, true
			}
		}
		if hides && relaxed[i].MatchString(stripped) {
			return rule.id, rule.msg, true
		}
	}
	return "", "", false
}

// Sanitize removes hidden characters and redacts secrets and PII.
func Sanitize(input string) (string, []string) {
	// Redact with every invisible character removed, so they cannot split a
	// secret. Keep the gentler cleaning when there is nothing to redact.
	compact := strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, input)
	if redacted, labels := RedactPII(compact); len(labels) > 0 {
		return redacted, labels
	}
	return StripHiddenUnicode(input), nil
}

// SanitizeDocument is Sanitize for a string that may itself hold JSON, such as
// tool-call arguments. Values are redacted one by one, so the document stays
// valid. It returns the input's own bytes when there is nothing to redact.
func SanitizeDocument(input string) (string, []string) {
	trimmed := strings.TrimSpace(input)
	// strictjson also rules out duplicate keys, which would hide a value here.
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') || strictjson.Check([]byte(trimmed)) != nil {
		return Sanitize(input)
	}
	var doc any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return Sanitize(input)
	}
	var labels []string
	clean := func(s string) string {
		out, found := SanitizeDocument(s)
		for _, label := range found {
			if !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
		}
		return out
	}
	var walk func(v any) any
	walk = func(v any) any {
		switch val := v.(type) {
		case string:
			return clean(val)
		case []any:
			for i := range val {
				val[i] = walk(val[i])
			}
		case map[string]any:
			keys := make([]string, 0, len(val))
			for k := range val {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out := make(map[string]any, len(val))
			for _, k := range keys {
				name := clean(k)
				for n := 2; ; n++ { // two redacted keys must not collapse into one
					if _, taken := out[name]; !taken {
						break
					}
					name = fmt.Sprintf("%s_%d", clean(k), n)
				}
				out[name] = walk(val[k])
			}
			return out
		}
		return v
	}
	doc = walk(doc)
	if len(labels) == 0 {
		return StripHiddenUnicode(input), nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return Sanitize(input)
	}
	return strings.TrimRight(buf.String(), "\n"), labels
}

// InspectPrompt runs the deterministic fast-path inspection and PII redaction.
func InspectPrompt(input string) Verdict {
	start := time.Now()
	if id, reason, found := DetectInjection(input); found {
		return Verdict{Allowed: false, RuleID: id, Reason: reason, Severity: "critical", LatencyMicros: time.Since(start).Microseconds()}
	}
	text, labels := Sanitize(input)
	return Verdict{
		Allowed:        true,
		RuleID:         "PW-OK",
		Reason:         "prompt permitted",
		Severity:       "info",
		RedactedFields: labels,
		SanitizedText:  text,
		LatencyMicros:  time.Since(start).Microseconds(),
	}
}

// RedactPII scrubs sensitive PII and API credentials from prompts or model completions.
func RedactPII(text string) (string, []string) {
	out := text
	var found []string
	for _, r := range piiRules {
		if r.re.MatchString(out) {
			found = append(found, r.label)
			if r.label == "EMAIL" {
				out = replaceEmails(out, r.re, r.replacement)
			} else {
				out = r.re.ReplaceAllString(out, r.replacement)
			}
		}
	}
	if redacted, ok := redactCards(out); ok {
		out, found = redacted, append(found, "CREDIT_CARD")
	}
	return out, found
}

// replaceEmails leaves the letter of an escape such as \n in place, so that
// "\nbob@example.com" inside quoted text does not lose it.
func replaceEmails(s string, re *regexp.Regexp, replacement string) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringIndex(s, -1) {
		start := m[0]
		if start > 0 && s[start-1] == '\\' && strings.IndexByte("nrtbf", s[start]) >= 0 {
			start++
		}
		b.WriteString(s[last:start])
		b.WriteString(replacement)
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// maxTracked bounds the memory a caller can consume by inventing identities.
const maxTracked = 10000

// TokenBudgetBreaker enforces per-caller token limits to prevent prompt-injection DoS and wallet drain.
type TokenBudgetBreaker struct {
	mu           sync.Mutex
	maxPerWindow int
	window       time.Duration
	usage        map[string]*userWindow
}

type userWindow struct {
	tokens    int
	resetTime time.Time
}

// NewTokenBudgetBreaker allows maxTokens per caller in each window.
func NewTokenBudgetBreaker(maxTokens int, window time.Duration) *TokenBudgetBreaker {
	return &TokenBudgetBreaker{
		maxPerWindow: maxTokens,
		window:       window,
		usage:        make(map[string]*userWindow),
	}
}

// Allow checks and debits estimated tokens (~len/4) for a caller.
func (tb *TokenBudgetBreaker) Allow(userID string, estimatedTokens int) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	w := tb.windowLocked(userID)
	if w.tokens+estimatedTokens > tb.maxPerWindow {
		return false
	}
	w.tokens += estimatedTokens
	return true
}

// Debit charges tokens already spent (completion output), even past the limit.
func (tb *TokenBudgetBreaker) Debit(userID string, tokens int) {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tokens > 0 {
		w := tb.windowLocked(userID)
		w.tokens += min(tokens, tb.maxPerWindow+1)
	}
}

func (tb *TokenBudgetBreaker) windowLocked(key string) *userWindow {
	now := time.Now()
	w, ok := tb.usage[key]
	if ok && !now.After(w.resetTime) {
		return w
	}
	if !ok && len(tb.usage) >= maxTracked {
		for k, v := range tb.usage {
			if now.After(v.resetTime) {
				delete(tb.usage, k)
			}
		}
		if len(tb.usage) >= maxTracked {
			key = "\x00overflow" // newcomers share one budget until windows expire
			if w, ok = tb.usage[key]; ok && !now.After(w.resetTime) {
				return w
			}
		}
	}
	w = &userWindow{resetTime: now.Add(tb.window)}
	tb.usage[key] = w
	return w
}
