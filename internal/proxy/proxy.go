// Package proxy is the OpenAI-compatible HTTP front end of the firewall.
package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TatiShayo/promptwall/internal/firewall"
	"github.com/TatiShayo/promptwall/internal/strictjson"
)

const (
	maxRequest  = 2 << 20
	maxResponse = 4 << 20
)

// Config wires the proxy together.
type Config struct {
	Upstream string
	Breaker  *firewall.TokenBudgetBreaker
	Audit    io.Writer
	// TrustUserHeader budgets by X-User-ID. Only set it behind a gateway that
	// authenticates callers and overwrites the header.
	TrustUserHeader bool
	// TrustSystemPrompt skips injection rules for system/developer messages,
	// so "never reveal your system prompt" is not itself blocked.
	TrustSystemPrompt bool
	Timeout           time.Duration
}

type auditEvent struct {
	Timestamp string           `json:"timestamp"`
	Source    string           `json:"source"`
	EventType string           `json:"event_type"`
	UserID    string           `json:"user_id"`
	Client    string           `json:"client"`
	Verdict   firewall.Verdict `json:"verdict"`
}

type proxy struct {
	Config
	mu     sync.Mutex
	client *http.Client
}

type caller struct{ user, key string }

// Keys whose values must reach the other side byte for byte.
var opaque = map[string]bool{"id": true, "tool_call_id": true, "call_id": true, "model": true, "object": true, "system_fingerprint": true}

// NewHandler returns the proxy routes.
func NewHandler(cfg Config) http.Handler {
	if cfg.Timeout == 0 {
		cfg.Timeout = 120 * time.Second
	}
	p := &proxy{Config: cfg, client: &http.Client{
		Timeout: cfg.Timeout,
		// Never replay a prompt or credential to wherever a redirect points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"promptwall"}`))
	})
	mux.HandleFunc("POST /v1/chat/completions", p.chat)
	return mux
}

func (p *proxy) identify(r *http.Request) caller {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	user := r.Header.Get("X-User-ID")
	if len(user) > 128 {
		user = strings.ToValidUTF8(user[:128], "")
	}
	c := caller{user: user, key: "ip:" + ip}
	if user == "" {
		c.user = "anonymous"
	} else if p.TrustUserHeader {
		c.key = "user:" + user
	}
	return c
}

func (p *proxy) emit(c caller, eventType string, v firewall.Verdict) {
	b, err := json.Marshal(auditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    "promptwall",
		EventType: eventType,
		UserID:    c.user,
		Client:    c.key,
		Verdict:   v,
	})
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.Audit.Write(append(b, '\n')); err != nil {
		log.Printf("audit log write failed: %v", err)
	}
}

func (p *proxy) reject(w http.ResponseWriter, c caller, status int, eventType string, v firewall.Verdict) {
	p.emit(c, eventType, v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func malformed(reason string) firewall.Verdict {
	return firewall.Verdict{RuleID: "PW-400", Reason: reason, Severity: "medium"}
}

func decode(data []byte) (any, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err := dec.Decode(&v)
	return v, err
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n"), err
}

// scan inspects and rewrites every string in a request.
type scan struct {
	checkInjection bool
	rule, reason   string
	labels         []string
	binary         int // bytes of inline images and audio, not charged as text
}

func (s *scan) detect(text string) {
	if !s.checkInjection || s.rule != "" {
		return
	}
	if id, reason, found := firewall.DetectInjection(text); found {
		s.rule, s.reason = id, reason
	}
}

func (s *scan) addLabels(labels []string) {
	for _, l := range labels {
		if !slices.Contains(s.labels, l) {
			s.labels = append(s.labels, l)
		}
	}
}

func isBase64Data(s string) bool {
	if s == "" {
		return false
	}
	if _, err := base64.StdEncoding.DecodeString(s); err == nil {
		return true
	}
	_, err := base64.RawStdEncoding.DecodeString(s)
	return err == nil
}

func isSafeBinaryDataURL(value string, prefixes []string) bool {
	lower := strings.ToLower(value)
	matched := false
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	meta, payload, ok := strings.Cut(value, ",")
	return ok && strings.HasSuffix(strings.ToLower(meta), ";base64") && isBase64Data(payload)
}

var (
	safeImagePrefixes = []string{"data:image/png;", "data:image/jpeg;", "data:image/jpg;", "data:image/gif;", "data:image/webp;"}
	safeFilePrefixes  = []string{"data:application/pdf;", "data:image/png;", "data:image/jpeg;", "data:image/jpg;", "data:image/gif;", "data:image/webp;", "data:audio/"}
)

func binaryField(parent, key, value string) bool {
	switch {
	case parent == "image_url" && key == "url":
		return isSafeBinaryDataURL(value, safeImagePrefixes)
	case parent == "file" && key == "file_data":
		return isSafeBinaryDataURL(value, safeFilePrefixes)
	case parent == "input_audio" && key == "data":
		return isBase64Data(value)
	}
	return false
}

// inspectBase64DataURL decodes non-binary base64 data URLs (e.g. text/plain,
// image/svg+xml, application/json) so smuggled injections cannot hide inside
// file_data or image_url fields.
func (s *scan) inspectBase64DataURL(value string) {
	if !strings.HasPrefix(strings.ToLower(value), "data:") {
		return
	}
	meta, payload, ok := strings.Cut(value, ",")
	if !ok || !strings.HasSuffix(strings.ToLower(meta), ";base64") || len(payload) > 1<<20 {
		return
	}
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload)); err == nil {
		s.detect(string(decoded))
	}
}

func (s *scan) walk(v any, parent, key string) any {
	switch val := v.(type) {
	case string:
		if binaryField(parent, key, val) {
			s.binary += len(val)
			return val
		}
		s.detect(val)
		s.inspectBase64DataURL(val)
		if key == "arguments" { // JSON inside a string: check the decoded values too
			if nested, err := decode([]byte(val)); err == nil {
				inner := scan{checkInjection: s.checkInjection}
				inner.walk(nested, "", "")
				if inner.rule != "" && s.rule == "" {
					s.rule, s.reason = inner.rule, inner.reason
				}
			}
		}
		if opaque[key] {
			return val
		}
		clean, labels := firewall.SanitizeDocument(val)
		s.addLabels(labels)
		return clean
	case []any:
		for i := range val {
			val[i] = s.walk(val[i], parent, key)
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(val))
		for _, k := range keys {
			s.detect(k)
			item := s.walk(val[k], key, k)
			name := k
			if cleanKey, labels := firewall.Sanitize(k); len(labels) > 0 {
				s.addLabels(labels)
				name = cleanKey
				for n := 2; ; n++ {
					if _, taken := out[name]; !taken {
						break
					}
					name = fmt.Sprintf("%s_%d", cleanKey, n)
				}
			}
			out[name] = item
		}
		return out
	}
	return v
}

// joinedTexts catches directives split across several content parts, both when
// split on word boundaries ("ignore", "previous instructions") and mid-word
// ("ign", "ore previous instructions").
func joinedTexts(content any) (string, string) {
	parts, ok := content.([]any)
	if !ok {
		return "", ""
	}
	var texts []string
	for _, part := range parts {
		if m, ok := part.(map[string]any); ok {
			if text, ok := m["text"].(string); ok {
				texts = append(texts, text)
			}
		}
	}
	return strings.Join(texts, " "), strings.Join(texts, "")
}

// Upstream servers written in Go match keys case-insensitively, so a key that
// differs only in case from one we interpret would slip past us.
var (
	reserved        = []string{"messages", "model", "stream", "stream_options", "tools", "n", "logprobs"}
	reservedMessage = []string{"role", "content", "text", "arguments", "tool_calls", "function", "image_url", "file", "input_audio"}
)

func badMessageKey(v any) string {
	switch val := v.(type) {
	case []any:
		for _, item := range val {
			if bad := badMessageKey(item); bad != "" {
				return bad
			}
		}
	case map[string]any:
		for k, item := range val {
			for _, name := range reservedMessage {
				if k != name && strings.EqualFold(k, name) {
					return k
				}
			}
			if bad := badMessageKey(item); bad != "" {
				return bad
			}
		}
	}
	return ""
}

func (p *proxy) inspect(body map[string]any) (*scan, *firewall.Verdict) {
	for k := range body {
		for _, name := range reserved {
			if k != name && strings.EqualFold(k, name) {
				v := malformed("unexpected key " + k)
				return nil, &v
			}
		}
	}
	messages, ok := body["messages"].([]any)
	if !ok || len(messages) == 0 {
		v := malformed("messages must be a non-empty array")
		return nil, &v
	}
	if bad := badMessageKey(messages); bad != "" {
		v := malformed("unexpected key " + bad)
		return nil, &v
	}
	total := &scan{}
	run := func(s *scan) *firewall.Verdict {
		total.binary += s.binary
		total.addLabels(s.labels)
		if s.rule != "" {
			return &firewall.Verdict{RuleID: s.rule, Reason: s.reason, Severity: "critical"}
		}
		return nil
	}
	for i, item := range messages {
		m, ok := item.(map[string]any)
		if !ok {
			v := malformed("every message must be an object")
			return nil, &v
		}
		role, _ := m["role"].(string)
		s := &scan{checkInjection: !(p.TrustSystemPrompt && (role == "system" || role == "developer"))}
		spaced, compact := joinedTexts(m["content"])
		s.detect(spaced)
		s.detect(compact)
		messages[i] = s.walk(m, "messages", "")
		if v := run(s); v != nil {
			return nil, v
		}
	}
	// Tool descriptions and every other field are model input too.
	rest := &scan{checkInjection: true}
	keys := make([]string, 0, len(body))
	for k := range body {
		if k != "messages" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		body[k] = rest.walk(body[k], "", k)
	}
	if v := run(rest); v != nil {
		return nil, v
	}
	return total, nil
}

func (p *proxy) chat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	c := p.identify(r)

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
	if err != nil {
		p.reject(w, c, http.StatusRequestEntityTooLarge, "request_rejected", malformed("request unreadable or larger than 2 MiB"))
		return
	}
	if err := strictjson.Check(raw); err != nil {
		p.reject(w, c, http.StatusBadRequest, "request_rejected", malformed("invalid request: "+err.Error()))
		return
	}
	value, err := decode(raw)
	body, ok := value.(map[string]any)
	if err != nil || !ok {
		p.reject(w, c, http.StatusBadRequest, "request_rejected", malformed("request must be a JSON object"))
		return
	}

	result, blocked := p.inspect(body)
	if blocked != nil {
		blocked.LatencyMicros = time.Since(start).Microseconds()
		status, event := http.StatusForbidden, "prompt_blocked"
		if blocked.RuleID == "PW-400" {
			status, event = http.StatusBadRequest, "request_rejected"
		}
		p.reject(w, c, status, event, *blocked)
		return
	}
	if len(result.labels) > 0 {
		p.emit(c, "prompt_pii_redacted", firewall.Verdict{Allowed: true, RuleID: "PW-PII", Reason: "input PII scrubbed", Severity: "medium", RedactedFields: result.labels})
	}

	// A secret can be split across stream chunks, so the whole completion is
	// fetched, redacted and only then replayed as server-sent events.
	wantStream, isBool := body["stream"].(bool)
	if body["stream"] != nil && !isBool {
		// Some servers read 1 or "true" as true and would stream past us.
		p.reject(w, c, http.StatusBadRequest, "request_rejected", malformed("stream must be true or false"))
		return
	}
	includeUsage := false
	if wantStream {
		if opts, ok := body["stream_options"].(map[string]any); ok {
			includeUsage, _ = opts["include_usage"].(bool)
		}
		body["stream"] = false
		delete(body, "stream_options")
	}

	forwarded, err := encode(body)
	if err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
	// Charge for everything the model will read, keys and tool schemas included.
	// Base64 media payloads still pay a reduced rate so oversized media cannot bypass budgets.
	tokens := (len(forwarded)-result.binary)/4 + result.binary/512 + 1
	if !p.Breaker.Allow(c.key, tokens) {
		w.Header().Set("Retry-After", "60")
		p.reject(w, c, http.StatusTooManyRequests, "budget_exceeded", firewall.Verdict{RuleID: "PW-429", Reason: "token budget exceeded", Severity: "high"})
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, strings.TrimRight(p.Upstream, "/")+"/v1/chat/completions", bytes.NewReader(forwarded))
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if auth := r.Header.Get("Authorization"); auth != "" {
		upReq.Header.Set("Authorization", auth)
	}
	resp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(respBody) > maxResponse {
		http.Error(w, "upstream response unreadable or too large", http.StatusBadGateway)
		return
	}

	out, completion, labels := scrubResponse(respBody)
	p.Breaker.Debit(c.key, completionTokens(completion, len(out)))
	if len(labels) > 0 {
		p.emit(c, "response_pii_redacted", firewall.Verdict{Allowed: true, RuleID: "PW-PII", Reason: "output PII scrubbed", Severity: "medium", RedactedFields: labels})
	}

	if retry := resp.Header.Get("Retry-After"); retry != "" {
		w.Header().Set("Retry-After", retry)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if resp.StatusCode == http.StatusOK && completion == nil {
		// Anything else, an event stream included, cannot be inspected.
		http.Error(w, "upstream did not return a JSON completion", http.StatusBadGateway)
		return
	}
	if wantStream && resp.StatusCode == http.StatusOK {
		if _, ok := completion["choices"].([]any); !ok {
			http.Error(w, "upstream did not return a chat completion", http.StatusBadGateway)
			return
		}
		writeStream(w, completion, includeUsage)
		return
	}
	if completion != nil {
		w.Header().Set("Content-Type", "application/json")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}

// scrubResponse redacts string values only, so numbers and structure survive.
func scrubResponse(body []byte) ([]byte, map[string]any, []string) {
	value, err := decode(body)
	completion, ok := value.(map[string]any)
	if err != nil || !ok {
		text, labels := firewall.RedactPII(string(body))
		return []byte(text), nil, labels
	}
	s := &scan{}
	var walk func(v any, key string) any
	walk = func(v any, key string) any {
		switch val := v.(type) {
		case string:
			if opaque[key] {
				return val
			}
			text, labels := firewall.SanitizeDocument(val)
			s.addLabels(labels)
			return text
		case []any:
			for i := range val {
				val[i] = walk(val[i], key)
			}
		case map[string]any:
			for k, item := range val {
				val[k] = walk(item, k)
			}
		}
		return v
	}
	walk(completion, "")
	// logprobs spell the completion out token by token, out of reach of the
	// patterns above.
	if choices, ok := completion["choices"].([]any); ok {
		for _, item := range choices {
			if choice, ok := item.(map[string]any); ok {
				delete(choice, "logprobs")
			}
		}
	}
	out, err := encode(completion)
	if err != nil {
		return []byte(`{"error":"could not re-encode upstream response"}`), nil, s.labels
	}
	return out, completion, s.labels
}

func completionTokens(completion map[string]any, size int) int {
	if usage, ok := completion["usage"].(map[string]any); ok {
		if n, ok := usage["completion_tokens"].(json.Number); ok {
			if v, err := n.Int64(); err == nil && v >= 0 {
				return int(v)
			}
		}
	}
	return size / 4
}

func writeStream(w http.ResponseWriter, completion map[string]any, includeUsage bool) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	chunk := func(choices []any) map[string]any {
		return map[string]any{"id": completion["id"], "object": "chat.completion.chunk", "created": completion["created"], "model": completion["model"], "choices": choices}
	}
	send := func(v map[string]any) {
		if b, err := encode(v); err == nil {
			_, _ = w.Write(append(append([]byte("data: "), b...), '\n', '\n'))
		}
	}
	choices, _ := completion["choices"].([]any)
	for i, item := range choices {
		choice, _ := item.(map[string]any)
		delta, _ := choice["message"].(map[string]any)
		if calls, ok := delta["tool_calls"].([]any); ok {
			for n, call := range calls {
				if m, ok := call.(map[string]any); ok {
					m["index"] = n
				}
			}
		}
		index := choice["index"]
		if index == nil {
			index = i
		}
		send(chunk([]any{map[string]any{"index": index, "delta": delta, "finish_reason": choice["finish_reason"]}}))
	}
	if includeUsage {
		usage := chunk([]any{})
		usage["usage"] = completion["usage"]
		send(usage)
	}
	_, _ = w.Write([]byte("data: [DONE]\n\n"))
}
