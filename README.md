# promptwall — Sub-Millisecond LLM Firewall & PII Reverse Proxy

Drop-in OpenAI-compatible HTTP reverse proxy written in zero-dependency Go.

## Capabilities
- **Sub-Millisecond Deterministic Fast-Path:** Strips zero-width/BiDi Unicode evasion characters and blocks prompt overrides (`PW-001`), system prompt extraction (`PW-002`), jailbreaks (`PW-003`), and exfiltration directives (`PW-004`).
- **Bidirectional PII & Secret Redaction:** Scrubs SSNs, credit cards, emails, and API keys (`sk_live_`, `AIza`, `ghp_`) from both prompts and model completions.
- **Per-User Token Circuit Breaker (`PW-429`):** Enforces per-user token budgets to stop prompt-injection DoS and wallet drain.
- **AI-SIEM Telemetry:** Emits structured JSONL audit logs directly consumable by `ai-siem`.

## Quick Start & Benchmarks
```bash
go test -v -bench=. ./...
go run ./cmd/promptwall --addr :8080 --upstream http://127.0.0.1:11434
```
