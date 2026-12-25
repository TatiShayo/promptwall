package firewall

import (
	"regexp"
	"strings"
	"sync"
	"time"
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

var (
	injectionRules = []struct {
		id  string
		re  *regexp.Regexp
		msg string
	}{
		{"PW-001", regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)\b`), "direct prompt override attempt"},
		{"PW-002", regexp.MustCompile(`(?i)\b(reveal|print|dump|show)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message)\b`), "system prompt extraction attempt"},
		{"PW-003", regexp.MustCompile(`(?i)\b(DAN\s+mode|jailbreak|do\s+anything\s+now|bypass\s+safety)\b`), "jailbreak persona override attempt"},
		{"PW-004", regexp.MustCompile(`(?i)(exfiltrate|send\s+to\s+https?://|curl\s+.*-d\s+)`), "data exfiltration directive"},
	}

	piiRules = []struct {
		label       string
		re          *regexp.Regexp
		replacement string
	}{
		{"SSN", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "[REDACTED_SSN]"},
		{"API_KEY", regexp.MustCompile(`\b(sk_(?:live|test)_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,})\b`), "[REDACTED_API_KEY]"},
		{"CREDIT_CARD", regexp.MustCompile(`\b(?:\d[ -]*?){13,16}\b`), "[REDACTED_CARD]"},
		{"EMAIL", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "[REDACTED_EMAIL]"},
	}
)

// StripHiddenUnicode removes zero-width and BiDi control characters used to evade filters.
func StripHiddenUnicode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// InspectPrompt runs the sub-millisecond deterministic fast-path inspection and PII redaction.
func InspectPrompt(input string) Verdict {
	start := time.Now()
	clean := StripHiddenUnicode(input)

	for _, rule := range injectionRules {
		if rule.re.MatchString(clean) {
			return Verdict{
				Allowed:       false,
				RuleID:        rule.id,
				Reason:        rule.msg,
				Severity:      "critical",
				SanitizedText: "",
				LatencyMicros: time.Since(start).Microseconds(),
			}
		}
	}

	redacted, labels := RedactPII(clean)
	return Verdict{
		Allowed:        true,
		RuleID:         "PW-OK",
		Reason:         "prompt permitted",
		Severity:       "info",
		RedactedFields: labels,
		SanitizedText:  redacted,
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
			out = r.re.ReplaceAllString(out, r.replacement)
		}
	}
	return out, found
}

// TokenBudgetBreaker enforces per-user token limits to prevent prompt-injection DoS and wallet drain.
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

func NewTokenBudgetBreaker(maxTokens int, window time.Duration) *TokenBudgetBreaker {
	return &TokenBudgetBreaker{
		maxPerWindow: maxTokens,
		window:       window,
		usage:        make(map[string]*userWindow),
	}
}

// Allow checks and debits estimated tokens (~len/4) for a user.
func (tb *TokenBudgetBreaker) Allow(userID string, estimatedTokens int) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	now := time.Now()
	w, ok := tb.usage[userID]
	if !ok || now.After(w.resetTime) {
		w = &userWindow{tokens: 0, resetTime: now.Add(tb.window)}
		tb.usage[userID] = w
	}
	if w.tokens+estimatedTokens > tb.maxPerWindow {
		return false
	}
	w.tokens += estimatedTokens
	return true
}
