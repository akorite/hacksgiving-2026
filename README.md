<img src="assets/icon.svg" width="56" height="56" alt="Cupbearer">

# Cupbearer

Detonate untrusted PDFs, scripts, repos, `SKILL.md` files, and URLs inside a disposable Fly.io Sprite with zero connectors and deny-all egress, then roll the Sprite back to a clean NVMe checkpoint.

No web UI, cookies, or browser surface. Output goes straight to Telegram, Box, CLI, or MCP.

| PDF hidden-text X-Ray | Malicious `SKILL.md` report |
| --- | --- |
| ![PDF hidden-text X-Ray](assets/xray-invoice-preview.png) | ![SKILL.md report](assets/xray-skill-preview.png) |

## Quickstart

Run the 4-stage local demo (ephemeral SQLite, leaves your working directory clean):

```bash
uv run --locked cupbearer flight
```

Run tests:

```bash
uv run --locked --extra dev pytest
```

## How it works

- **Two Sprites:** Butler holds Fly.io Connectors (`Telegram`, `Box`, `Pinecone`, `Gemini`/`Ollama`). Untrusted payloads only run on a separate Airlock Sprite with zero connectors and wildcard-deny egress.
- **Canaries + audit hooks:** Executables and fenced Python blocks in `SKILL.md` run with planted decoy credentials (`GITHUB_TOKEN`, `OPENAI_API_KEY`, `.aws/credentials`, `canary/credentials.txt`) under `sys.addaudithook` (`.py`) or `strace` (`.sh`).
- **NVMe rollback:** Every remote run restores the baseline Airlock checkpoint and records `checkpoint_restore_ms` plus a monotonic run counter.
- **PDF sanitization:** Verified PDFs are re-rasterized as image-only pages with detonation metadata in PDF Info fields (no extractable page text).
- **Pinecone memory:** `trust-baseline` catches vendor bank/IBAN changes on owner-approved invoices; `immune-memory` stores nonce-stripped attack signatures to catch repeat variants.

## CLI (`cupbearer taste`)

Writes bytes to `-o` only on `VERIFIED` (`exit 0`). Returns `2` on `MALICIOUS`, `3` on `SUSPICIOUS`/`INCONCLUSIVE`/errors, and writes zero bytes on non-verified outcomes. Executables, skills, and repos cap at `INCONCLUSIVE` by design.

```bash
# Against a deployed Butler Sprite
export CUPBEARER_URL=https://butler.example
export CUPBEARER_INSPECT_TOKEN=scoped-inspect-token
cupbearer taste ./SKILL.md
cupbearer flight --remote "$CUPBEARER_URL"

# Local PDF sanitization
cupbearer taste ./invoice.pdf -o ./sanitized.pdf

# Explicit local dynamic execution opt-in
cupbearer taste ./SKILL.md --allow-unsafe-local-exec
```

## MCP (`cupbearer-mcp`)

Stdio JSON-RPC server exposing read-only tools: `taste_file`, `taste_url`, `taste_skill`, `taste_repo`, `get_inspection`. Returns scrubbed structured verdicts only—never raw hidden prompt text or analyzer stdout.

```json
{
  "mcpServers": {
    "cupbearer": {
      "command": "cupbearer-mcp",
      "args": ["--remote", "https://butler.example"],
      "env": {
        "CUPBEARER_INSPECT_TOKEN": "scoped-inspect-token"
      }
    }
  }
}
```

Pass `--allow-unsafe-local-exec` instead of `--remote` for local dynamic testing.

## Deploy on Fly.io Sprites

1. On **Airlock (`cupbearer-airlock`)**, run `bash deploy/airlock-baseline.sh`, apply wildcard-deny egress, snapshot a baseline checkpoint, and save `AIRLOCK_BASELINE_CHECKPOINT_ID`.
2. Attach Fly.io Connectors to **Butler (`cupbearer`)** only:
   - `AIRLOCK_CONNECTION_ID` → `https://api.sprites.dev/v1/sprites/cupbearer-airlock`
   - `TELEGRAM_CONNECTION_ID` → `https://api.telegram.org` (`/bot{token}`)
   - `TELEGRAM_FILE_CONNECTION_ID` → `https://api.telegram.org` (`/file/bot{token}`)
   - `BOX_CONNECTION_ID` (+ `BOX_UPLOAD_CONNECTION_ID` for custom API)
   - `PINECONE_CONNECTION_ID` → Custom API Connector pointed at your integrated index host (`https://<index>.svc.<env>.pinecone.io`)
   - `LLM_CONNECTION_ID` → Gemini or Ollama (`LLM_PROVIDER=gemini|ollama|off`, `LLM_MODEL`)
3. Set `PUBLIC_BASE_URL`, `DESK_ACCESS_TOKEN`, `CUPBEARER_INSPECT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_CHAT_ID`, `AIRLOCK_BASELINE_CHECKPOINT_ID`, `PINECONE_INDEX_HOST`, and distinct `BOX_INBOX_FOLDER_ID` / `BOX_HOLD_FOLDER_ID` / `BOX_VERIFIED_FOLDER_ID`. Run `uv sync --locked` and start the single-worker command from `deploy/cupbearer-service.json`.
4. Point the Telegram webhook at `PUBLIC_BASE_URL/api/webhooks/telegram` with `TELEGRAM_WEBHOOK_SECRET`. Commands: `/replay invoice`, `/replay clean`, `/replay skill`, `/replay script`, `/sync`, inline Approve/Discard, and reply-to-message Q&A.
5. Verify live deployment:

```bash
uv run --locked python deploy/setup_sprites.py --probe
uv run --locked python deploy/setup_sprites.py --smoke
```

## License

MIT — see [LICENSE](LICENSE).
