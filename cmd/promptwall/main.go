// Command promptwall runs the LLM firewall proxy.
package main

import (
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/TatiShayo/promptwall/internal/firewall"
	"github.com/TatiShayo/promptwall/internal/proxy"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	upstream := flag.String("upstream", "http://127.0.0.1:11434", "upstream OpenAI-compatible base URL")
	maxTokens := flag.Int("max-tokens", 8000, "token budget per caller per minute")
	auditPath := flag.String("audit-log", "", "JSONL audit log path (defaults to stdout)")
	trustUser := flag.Bool("trust-user-header", false, "budget by X-User-ID (only behind an authenticating gateway)")
	trustSystem := flag.Bool("trust-system-prompt", false, "skip injection rules for system/developer messages")
	timeout := flag.Duration("upstream-timeout", 120*time.Second, "upstream request timeout")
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

	srv := &http.Server{
		Addr: *addr,
		Handler: proxy.NewHandler(proxy.Config{
			Upstream:          *upstream,
			Breaker:           firewall.NewTokenBudgetBreaker(*maxTokens, time.Minute),
			Audit:             logOut,
			TrustUserHeader:   *trustUser,
			TrustSystemPrompt: *trustSystem,
			Timeout:           *timeout,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      *timeout + 15*time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("promptwall listening on %s -> %s", *addr, *upstream)
	log.Fatal(srv.ListenAndServe())
}
