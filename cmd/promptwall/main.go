package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/TatiShayo/promptwall/internal/firewall"
)

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type auditEvent struct {
	Timestamp string           `json:"timestamp"`
	Source    string           `json:"source"`
	EventType string           `json:"event_type"`
	UserID    string           `json:"user_id"`
	Verdict   firewall.Verdict `json:"verdict"`
}

type auditSink struct {
	mu  sync.Mutex
	out io.Writer
}

func (a *auditSink) emit(ev auditEvent) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.out.Write(append(b, '\n'))
}

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	upstream := flag.String("upstream", "http://127.0.0.1:11434", "upstream OpenAI-compatible base URL")
	maxTokens := flag.Int("max-tokens", 8000, "per-user token budget per minute")
	auditPath := flag.String("audit-log", "", "optional JSONL audit log path")
	flag.Parse()

	var logOut io.Writer = os.Stdout
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("open audit log: %v", err)
		}
		defer f.Close()
		logOut = f
	}

	sink := &auditSink{out: logOut}
	breaker := firewall.NewTokenBudgetBreaker(*maxTokens, time.Minute)
	client := &http.Client{Timeout: 30 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"promptwall"}`))
	})

	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		userID := r.Header.Get("X-User-ID")
		if userID == "" {
			userID = "anonymous"
		}
		var req chatRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		totalChars := 0
		for i := range req.Messages {
			totalChars += len(req.Messages[i].Content)
			v := firewall.InspectPrompt(req.Messages[i].Content)
			if !v.Allowed {
				sink.emit(auditEvent{
					Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
					Source:    "promptwall",
					EventType: "prompt_blocked",
					UserID:    userID,
					Verdict:   v,
				})
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(v)
				return
			}
			req.Messages[i].Content = v.SanitizedText
		}

		estTokens := (totalChars / 4) + 1
		if !breaker.Allow(userID, estTokens) {
			v := firewall.Verdict{Allowed: false, RuleID: "PW-429", Reason: "per-user token budget exceeded", Severity: "high"}
			sink.emit(auditEvent{
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				Source:    "promptwall",
				EventType: "budget_exceeded",
				UserID:    userID,
				Verdict:   v,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(v)
			return
		}

		forwarded, _ := json.Marshal(req)
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, *upstream+"/v1/chat/completions", bytes.NewReader(forwarded))
		if err != nil {
			http.Error(w, "upstream error", http.StatusBadGateway)
			return
		}
		upReq.Header.Set("Content-Type", "application/json")
		if auth := r.Header.Get("Authorization"); auth != "" {
			upReq.Header.Set("Authorization", auth)
		}

		resp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "upstream unreachable", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		scrubbed, labels := firewall.RedactPII(string(respBody))
		if len(labels) > 0 {
			sink.emit(auditEvent{
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				Source:    "promptwall",
				EventType: "response_pii_redacted",
				UserID:    userID,
				Verdict:   firewall.Verdict{Allowed: true, RuleID: "PW-PII", Reason: "output PII scrubbed", Severity: "medium", RedactedFields: labels},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write([]byte(scrubbed))
	})

	fmt.Printf("promptwall listening on %s -> %s\n", *addr, *upstream)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
