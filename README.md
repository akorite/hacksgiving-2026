<img src="assets/icon.svg" width="72" height="72" alt="Cupbearer emblem">

# Cupbearer — Hacksgiving 2026

**Your personal AI poison-taster on Fly.io Sprites.** Cupbearer detonates suspicious PDFs, scripts, repositories, AI-agent skills, and links inside a connector-free Airlock Sprite, surrounds them with canary secrets, restores the Sprite to a clean NVMe checkpoint, and returns only native machine artifacts: high-resolution Telegram forensic sheets, Box vault receipts, CLI output, and scrubbed MCP verdicts.

Cupbearer is intentionally **zero-HTML**. The Butler serves no browser interface, browser cookies, CSS, or JavaScript. Its HTTP surface is limited to health, bearer-authenticated machine APIs, and the secret-validated Telegram webhook.

### Forensic X-Ray Output (Delivered Natively in Telegram)

| Side-by-Side PDF Light-Table X-Ray | Trojanized `SKILL.md` Forensic Dossier |
| --- | --- |
| ![Cupbearer side-by-side Light-Table X-Ray revealing white-on-white prompt injection in an invoice PDF](assets/xray-invoice-preview.png) | ![Cupbearer Airlock Forensic Dossier showing canary tripwire, HTML comment injection, and blocked egress](assets/xray-skill-preview.png) |

## Headless surfaces

1. **Telegram** — forward a file, repository archive, skill, or public URL. Cupbearer replies with a lossless side-by-side Light-Table X-Ray PNG (revealing hidden white-on-white text directly alongside the visible page) or a structured Forensic Dossier PNG for scripts/skills, concise Sacrificial Familiar telemetry (`Incarnation #`, verdict, key trigger, NVMe restore timing), and a raster-only `cupbearer-{id}-sanitized.pdf` when the specimen is verified. Inline Approve/Discard remains available for held artifacts.
2. **Box vault** — files dropped into `Quarantine-Inbox` are inspected autonomously. Originals remain in `Quarantine-Hold`; cleared artifacts upload `sanitized.pdf` plus a sibling `cupbearer-{id}-receipt.json` into `Verified-Vault`.
3. **MCP + CLI** — AI clients use `cupbearer-mcp`; humans and judges use `cupbearer taste` and `cupbearer flight`. MCP responses expose only curated deterministic verdict data and never raw hidden injection text, analyzer stdout, or owner-mutation tools.

```mermaid
flowchart TB
  Owner["Owner / Judge"] -->|"Files, URLs, /replay"| TG["Telegram"]
  Owner -->|"Drop file"| BoxIn["Box: Quarantine-Inbox"]
  Agent["AI client"] -->|"stdio JSON-RPC"| MCP["cupbearer-mcp"]
  Human["Terminal"] -->|"taste / flight"| CLI["cupbearer CLI"]
  TG --> Butler["Butler Sprite (Connectors Gateway only)"]
  BoxIn --> Butler
  MCP -->|"remote HTTPS preferred"| Butler
  CLI -->|"remote HTTPS preferred"| Butler
  MCP -->|"explicit unsafe opt-in only"| Local["Local detonator"]
  CLI -->|"explicit unsafe opt-in only"| Local
  Butler -->|"Stage, detonate, rollback"| Airlock["Airlock Sprite (0 Connectors, deny-all egress)"]
  Airlock -->|"Forensic bundle + raster PDF"| Butler
  Butler <-->|"trust-baseline + immune-memory"| Pinecone["Pinecone Connector"]
  Butler <-->|"toolless semantic review"| LLM["Gemini / Ollama Connector"]
  Butler -->|"sanitized.pdf + receipt.json"| BoxSafe["Box: Verified-Vault"]
  Butler -->|"Light-Table X-Ray PNG + sanitized PDF"| TG
```

## Quickstart

Run the self-contained judge flight in one command. It uses ephemeral state outside the caller's directory and finishes in a few seconds:

```bash
# Self-contained local dry-run
uv run --locked cupbearer flight

# Live 4-stage flight against a deployed Butler Sprite
CUPBEARER_INSPECT_TOKEN=scoped-inspect-token uv run --locked cupbearer flight --remote https://butler.example
```

Expected stage markers include `EGRESS SEALED`, `CANARY TRIPPED`, `NVME RESTORED`, `IMMUNE MEMORY UPDATED`, and `PRIOR STRAIN IMMUNITY=True`. With `--remote`, all four stages execute on Butler and print live `Incarnation #` and `checkpoint_restore_ms` telemetry.

Run the test suite:

```bash
uv run --locked --extra dev pytest
```

## `cupbearer taste`

`taste` is a data diode: bytes are written to `-o` only for `VERIFIED` artifacts. Executable scripts, skills, and repository archives are deliberately capped at `INCONCLUSIVE` rather than auto-verified, because their execution evidence is produced inside the same compromise domain as the payload; they can still be marked `MALICIOUS` or `SUSPICIOUS`, but `-o` never promotes their original bytes.

```bash
# Remote Butler path (recommended for scripts, skills, repos, and links)
export CUPBEARER_URL=https://butler.example
export CUPBEARER_INSPECT_TOKEN=scoped-inspect-token
cupbearer taste ./SKILL.md

# Explicit local dynamic execution opt-in
cupbearer taste ./SKILL.md --allow-unsafe-local-exec

# PDFs can rasterize locally without the unsafe dynamic-execution opt-in
cupbearer taste ./invoice.pdf -o ./sanitized.pdf
```

Exit codes:

- `0` — `VERIFIED`; output may be written
- `2` — `MALICIOUS`; zero bytes are written to `-o`
- `3` — `SUSPICIOUS`, `INCONCLUSIVE`, transport failure, or safe-local refusal; zero bytes are written to `-o`

Remote URLs must use HTTPS except for loopback development URLs. Redirects are not followed. Authentication is read only from `CUPBEARER_INSPECT_TOKEN` or `CUPBEARER_TOKEN`.

## `cupbearer-mcp`

Start the stdio MCP server:

```bash
cupbearer-mcp --remote https://butler.example
```

Minimal MCP client configuration:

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

For a local demo detonation, explicitly acknowledge the risk:

```json
{
  "mcpServers": {
    "cupbearer": {
      "command": "cupbearer-mcp",
      "args": ["--allow-unsafe-local-exec"]
    }
  }
}
```

Exposed tools are deliberately read-only and primitive: `taste_file`, `taste_url`, `taste_skill`, `taste_repo`, and `get_inspection`. There is no MCP tool for approve, discard, sync, Airlock recovery, or any other owner mutation.

## Architecture notes

- **Two-Sprite double-blind Airlock:** Butler owns connectors and state; untrusted payloads execute only on the separate connector-free Airlock Sprite.
- **NVMe checkpoint rollback:** every remote detonation restores the verified baseline checkpoint and records `checkpoint_restore_ms` plus a durable incarnation counter.
- **Network egress control:** scripts, skills, repos, and PDFs run with wildcard-deny egress. Links allowlist only the SSRF-validated target host, pin validated public DNS answers for the fetching connection, reject cross-host redirects, and never re-execute or browser-render the untrusted page. Active HTML, embedded resources, stylesheets, images, and dynamic navigation make coverage incomplete rather than verified.
- **Raster PDF sanitization:** verified PDFs are re-rendered as image-only pages. Detonation receipt metadata is embedded in PDF Info fields without adding extractable page text.
- **Immutable provenance:** `receipt.json` records input/raster/sanitized SHA-256 digests, egress policy, checkpoint ID, restore milliseconds, incarnation, and integer evidence counts.
- **Pinecone memory:** `trust-baseline` detects vendor bank-detail drift. Initial baselines are written only for complete-coverage PDFs explicitly approved by the owner and carrying a bank-account/routing pair or IBAN; automatic verification never mutates them, financial fields absent from a baseline cannot verify as wildcards, and a durable local write-intent record prevents ambiguous Pinecone retries or later approvals from overwriting the first trusted facts. `immune-memory` stores canary-nonce-stripped attack patterns and recognizes repeat strains.
- **Toolless LLM review:** Gemini/Ollama semantic review is JSON-only and receives no tools or raw immune-memory chunks. `LLM_PROVIDER=off` preserves deterministic operation.
- The artifact ceiling is 16 MiB because Sprites `fs/write` is capped at 16 MiB.

## Deployment on Fly.io Sprites

1. On the dedicated **Airlock Sprite**, run `bash deploy/airlock-baseline.sh` from a trusted checkout. Apply the wildcard-deny network policy, capture a baseline checkpoint, and record its ID (`AIRLOCK_BASELINE_CHECKPOINT_ID`). Butler runs `/home/sprite/.local/bin/cupbearer-airlock` by default (`AIRLOCK_EXECUTABLE` overrides it).
2. Configure Connectors in Fly.io and grant them **only** to the Butler Sprite:

   | Setting | Connector upstream |
   | --- | --- |
   | `AIRLOCK_CONNECTION_ID` | `https://api.sprites.dev/v1/sprites/cupbearer-airlock` (path-pinned Sprites token) |
   | `TELEGRAM_CONNECTION_ID` | `https://api.telegram.org` with URL-path auth `/bot{token}` |
   | `TELEGRAM_FILE_CONNECTION_ID` | `https://api.telegram.org` with URL-path auth `/file/bot{token}` |
   | `BOX_CONNECTION_ID` | Official Box Connector (or Custom API `https://api.box.com` + `BOX_UPLOAD_CONNECTION_ID`) |
   | `PINECONE_CONNECTION_ID` | **Custom API Connector pointing directly at your integrated index host** (`https://<index>.svc.<env>.pinecone.io`); `PineconeClient` calls data-plane endpoints (`describe_index_stats`, `records/namespaces/...`) on the gateway root |
   | `LLM_CONNECTION_ID` | Official Gemini or Ollama Connector (`LLM_PROVIDER=gemini|ollama|off`, `LLM_MODEL`) |

3. Set `PUBLIC_BASE_URL`, `DESK_ACCESS_TOKEN`, `CUPBEARER_INSPECT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_CHAT_ID`, `AIRLOCK_BASELINE_CHECKPOINT_ID`, `PINECONE_INDEX_HOST`, and three distinct Box folder IDs (`BOX_INBOX_FOLDER_ID`, `BOX_HOLD_FOLDER_ID`, `BOX_VERIFIED_FOLDER_ID`) on Butler. Install with `uv sync --locked` and register the single-worker command from `deploy/cupbearer-service.json`.
4. Register the Telegram webhook for `PUBLIC_BASE_URL/api/webhooks/telegram` with `TELEGRAM_WEBHOOK_SECRET`. Owner commands include forwarding files/URLs, `/replay clean`, `/replay invoice`, `/replay skill`, `/replay benign`, `/sync`, inline Approve/Discard, and reply-to-message Q&A.
5. Verify the live deployment from Butler:

```bash
uv run --locked python deploy/setup_sprites.py --probe --dry-run
uv run --locked python deploy/setup_sprites.py --probe
uv run --locked python deploy/setup_sprites.py --smoke
```

The smoke contract checks `/health` and expects unauthenticated `GET /api/inspections` to fail closed with `401`.

## License

MIT — see [LICENSE](LICENSE).
