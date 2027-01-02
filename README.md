# promptwall: LLM proxy with injection rules, redaction and a token budget

A dependency-free Go proxy for `POST /v1/chat/completions`.

```bash
go test -bench=. ./...
go run ./cmd/promptwall --upstream http://127.0.0.1:11434 --audit-log audit.jsonl
```

Point your client at `http://127.0.0.1:8080/v1`.

## What it does

- **Refuses** (`403`) prompt override (`PW-001`), system prompt extraction (`PW-002`), jailbreak (`PW-003`) and exfiltration (`PW-004`) phrasing, including versions disguised with invisible characters or look-alike letters.
- **Redacts** SSNs, card numbers, emails, API keys, JWTs and private keys in prompts and completions.
- **Limits** tokens per caller per minute (`429`, `PW-429`).
- **Logs** blocked, malformed, budget-exceeded, and PII-redacted verdicts as JSONL for [`ai-siem`](https://github.com/TatiShayo/ai-siem).

## Flags

| Flag | Default | |
|---|---|---|
| `--addr` | `127.0.0.1:8080` | Listen address |
| `--upstream` | `http://127.0.0.1:11434` | OpenAI-compatible server |
| `--max-tokens` | `8000` | Estimated tokens per caller per minute |
| `--audit-log` | stdout | JSONL file |
| `--trust-system-prompt` | off | Skip injection rules for system and developer messages |
| `--trust-user-header` | off | Budget by `X-User-ID`. Only behind a gateway that authenticates and overwrites it |
| `--upstream-timeout` | `2m` | |

It does not authenticate callers. See [WALKTHROUGH.md](WALKTHROUGH.md) for limits.
