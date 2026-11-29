---
title: Headless Cupbearer - Plan
type: feat
date: 2026-11-28
topic: headless-cupbearer
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-brainstorm
execution: code
---

# Headless Cupbearer - Plan

## Goal Capsule

- **Objective:** Enable personal operators, coding agents, and Hacksgiving 2026 judges to detonate untrusted files, links, skills, and repository archives through Fly.io Sprites and receive portable proof and scrubbed outputs entirely inside native surfaces (Telegram, Box, CLI, and MCP) with zero browser frontend.
- **Means:** Abolish the browser SPA and cookie/CSP/public-replay stack (`KTD1`), deliver native Telegram wipe GIFs and sanitized PDFs (`KTD8`), stamp post-detonation Sprites receipts into cleared PDFs and Box files (`KTD5`), separate clean non-invoice clearance from invoice baselines (`KTD3`), auto-immunize Pinecone with nonce-stripped signatures (`KTD4`), close offline repository and toolless Ollama skill-intent gaps (`KTD6`, `KTD7`), and ship zero-dependency `cupbearer-mcp` plus `cupbearer taste`/`flight` CLI entrypoints (`KTD9`).
- **Product authority:** `## Product Contract` governs scope, actors, flows, and acceptance boundaries; `## Planning Contract` and `## Implementation Units` govern technical mechanism, sequencing, and verification.
- **Execution profile:** Single pull request (`U1` through `U7`) with zero new third-party runtime dependencies; no production deploy dependency between units.
- **Stop conditions:** Stop and escalate if removing static web assets breaks `deploy/setup_sprites.py` live smoke probes, if PyMuPDF metadata stamping injects extractable page text into `sanitized.pdf`, or if any MCP response leaks unsanitized hidden prompt-injection text.
- **Who finishes and ships:** `ce-work` implements `U1` through `U7` in order, runs the Verification Contract to green, and leaves the repo ready for live Fly.io Sprites deployment and the `@flydotio` demo clip.
- **Open blockers:** None.

---

## Product Contract

### Summary

Cupbearer becomes a strictly zero-HTML, zero-cookie security airlock operating across three native surfaces: Telegram (looping X-Ray wipe animation, sanitized PDF delivery, inline approval, and Q&A), Box (quarantine vault carrying portable Sprites detonation proof inside cleared artifacts), and terminal/agent protocols (`cupbearer-mcp`, `cupbearer taste`, and `cupbearer flight`). Confirmed malicious detonations automatically immunize Pinecone before NVMe rollback, while toolless Ollama semantic checks and offline archive inspection close existing detection gaps for `SKILL.md` bundles and repositories.

### Problem Frame

Cupbearer currently splits its control plane across a cookie-authenticated web Light-Table, a Telegram bot, and a Box watcher. Maintaining the browser SPA forces custom session cookies, Origin CSRF checks, CSP headers, and public web replay carveouts onto a security service built for a hackathon with no UI/UX rubric, while Telegram breaks its own flow by redirecting the owner out to a browser tab just to inspect the X-Ray reveal.

At the same time, high-leverage headless capabilities remain incomplete. Coding agents such as Claude Code and Cursor have no MCP or CLI path to pre-taste untrusted `SKILL.md` files or PDFs before ingesting them; Pinecone immune memory only records attacks if a human manually clicks discard and currently embeds random per-run canary nonces that degrade similarity matching; repository tasting silently falls through to script execution; and judges cannot run a fast, zero-login live demonstration without touching a web UI.

### Key Decisions

- **Abolish the web application** (session-settled: user-directed — chosen over keeping the browser Light-Table and public web replay: eliminates browser auth/UI surface and doubles down on zero-frontend positioning for Hacksgiving 2026). Governs R1, R2, R3.
- **Keep bearer-authenticated machine HTTP intake** so remote CLI/MCP callers, Telegram webhooks, and live deployment smoke checks continue working without browser cookies or HTML routes. Governs R2.
- **Keep `cupbearer-mcp` synchronous with optional async alerts** because blocking an IDE or coding-agent tool call on a human Telegram button click causes hook timeouts. Governs R8, R9.
- **Use unsigned structured Sprites receipts rather than cryptographic keys** so detonation provenance travels inside cleared PDFs and Box files without violating Cupbearer's zero-secret Sprites posture. Governs R6, R7.
- **Inspect repositories as offline archives under the 16 MiB cap** under strict `deny-all` egress rather than live multi-host git clones that break single-host allowlists. Governs R13.
- **Keep semantic LLM triage advisory and toolless** so Ollama prose flags escalate to human review without touching tools or risking false positives in automatic Pinecone immune memory. Governs R11, R12.
- **Adopt a deadpan "Sacrificial Familiar" telemetry voice** across terminal and Telegram output so the NVMe checkpoint-resurrection mechanic lands for both Grand Prize engineering rigor and The Weird Uncle Award without theatrical clutter. Governs R5, R10.

### Actors

- A1. **Owner (Human Operator)** — Submits untrusted files or URLs via Telegram, Box, or local CLI; reviews forensic media, downloads sanitized PDFs, asks follow-up questions, and approves or discards held items.
- A2. **Host AI Agent (MCP / CLI Caller)** — An external coding or personal agent (such as Claude Code or Cursor) invoking Cupbearer pre-flight before reading untrusted files, links, `SKILL.md` skills, or repository archives.
- A3. **Hackathon Judge / Evaluator** — Runs a zero-login local or Sprite-backed `cupbearer flight` demonstration or reviews the 20-second `@flydotio` demo clip and repository.

### Requirements

**Zero-HTML Server & Auth Surface**
- R1. Remove all browser UI routes, static frontend assets, browser login flow, session cookies, Origin CSRF checks, CSP headers, and public web replay mode so the HTTP server never serves HTML, CSS, or JavaScript.
- R2. Preserve health checks, secret-verified Telegram webhook intake, and bearer-token-authenticated machine API endpoints while continuing to fail closed in production when required secrets or HTTPS configuration are missing.

**Native Telegram Forensic Delivery**
- R3. Remove the external browser X-Ray URL button from Telegram notifications so every inspection triage step completes inside chat.
- R4. Deliver a looping before-and-after X-Ray wipe animation directly in Telegram when visual page contrast exists (falling back cleanly to the static forensic card when no page render exists), and send the re-rasterized sanitized PDF directly in Telegram for PDF inspections alongside existing inline approve/discard actions and reply-to-message Q&A.
- R5. Format Telegram verdict captions and terminal telemetry in a concise, deadpan "Sacrificial Familiar" voice that reports the lifetime incarnation count survived across Airlock checkpoint resets, the triggering evidence, and measured NVMe restore latency.

**Portable Proof in Box & Cleared PDFs**
- R6. Emit a structured Sprites Detonation Receipt for every cleared Box artifact (both PDFs and non-PDFs) containing input and sanitized SHA-256 digests, verified Airlock egress policy, baseline checkpoint ID, measured NVMe checkpoint restore latency, and canary/audit-hook counts without introducing private signing keys.
- R7. Embed the structured Sprites Detonation Receipt inside every re-rasterized sanitized PDF's document metadata so isolation provenance travels with the file offline.

**Agent-to-Agent MCP & Unix CLI Surfaces**
- R8. Expose a zero-extra-dependency stdio MCP server entrypoint (`cupbearer-mcp`) offering synchronous pre-flight tasting tools for local files, URLs, `SKILL.md` skills, and repository archives, returning structured verdicts and sanitized artifact paths or scrubbed text without blocking on human chat callbacks.
- R9. Provide a `cupbearer taste` CLI entrypoint that acts as a Unix data diode: exiting `0` and emitting sanitized output on `VERIFIED`, and writing zero untrusted bytes while printing a concise forensic autopsy to stderr and exiting non-zero on `MALICIOUS` or `HELD`.
- R10. Provide a zero-login `cupbearer flight` CLI command that runs escalating built-in fixtures (clean invoice, white-on-white prompt-injection PDF, and booby-trapped `SKILL.md`) end-to-end and prints crisp live stage telemetry (`EGRESS SEALED`, `CANARY TRIPPED`, `NVME RESTORED`, `IMMUNE MEMORY UPDATED`) suitable for both judge tryout and a 20-second demo recording.

**Autonomous Immune Memory & Deepened Headless Detection**
- R11. Automatically upsert confirmed non-replay `MALICIOUS` verdicts driven by deterministic signals (canary hits, runtime audit-hook violations, or hidden-text injections) into Pinecone `immune-memory` immediately at verdict time after stripping per-run random canary nonce tokens so future variants match semantically.
- R12. Extend toolless Ollama/Gemini structured analysis on `SKILL.md` artifacts to detect covert prose-level credential theft or social-engineering intent, escalating flagged skills to `SUSPICIOUS` (never auto-upserting LLM-only flags into Pinecone `immune-memory`).
- R13. Implement offline `ArtifactKind.REPO` detonation for zip/tarball archives and directories within the 16 MiB artifact cap under strict `deny-all` egress, inspecting included `SKILL.md` files, package/setup manifests, and embedded scripts under the existing canary and runtime audit-hook harness.

### Key Flows

```mermaid
flowchart TB
  A1[Owner via Telegram or Box] --> P[Headless InspectionPipeline]
  A2[Host AI Agent via cupbearer-mcp or CLI] --> P
  A3[Judge via cupbearer flight] --> P
  P --> AL[Airlock Sprite: DENY_ALL + Canaries + Audit Hook]
  AL -->|NVMe restore in ms| AL
  AL --> V[Deterministic Verdict + Toolless Ollama Skill Intent]
  V -->|Deterministic MALICIOUS, nonces stripped| PC[Pinecone immune-memory]
  V -->|Wipe GIF + sanitized PDF + inline Q&A| TG[Telegram]
  V -->|sanitized PDF metadata + receipt.json| BX[Box Verified-Vault]
  V -->|Synchronous JSON or exit code| A2
```

- F1. **Zero-Browser Telegram PDF Triage**
  - **Trigger:** A1 forwards a suspicious invoice PDF to the Telegram bot (or a Box inbox drop completes).
  - **Actors:** A1
  - **Steps:** The pipeline detonates the PDF in the Airlock Sprite under `deny-all`, generates `sanitized.pdf` with embedded receipt metadata and renders a looping before/after X-Ray wipe animation, restores the Airlock NVMe checkpoint, auto-immunizes Pinecone if deterministically malicious, and posts the animation, sanitized PDF (when safe or approved), deadpan familiar caption, and inline approve/discard buttons to Telegram.
  - **Outcome:** A1 inspects the hidden-text reveal, downloads the clean PDF, or replies with follow-up questions without ever opening a browser.
  - **Covered by:** R1, R3, R4, R5, R7, R11

- F2. **Synchronous Agent Pre-Flight Tasting (`cupbearer-mcp` / `cupbearer taste`)**
  - **Trigger:** A2 is about to ingest an untrusted `SKILL.md`, PDF, URL, or repo archive.
  - **Actors:** A2
  - **Steps:** A2 invokes a `cupbearer-mcp` tool or `cupbearer taste`; the pipeline runs Airlock detonation (including offline repo archive inspection for `REPO` and toolless semantic intent triage for `SKILL.md`) and returns a synchronous verdict with sanitized output or a hard block reason.
  - **Outcome:** Malicious bytes and prompt injections never enter A2's context window or host workspace; deterministic attacks automatically update Pinecone immune memory.
  - **Covered by:** R8, R9, R11, R12, R13

- F3. **Box Quarantine Vault with Self-Proving Receipts**
  - **Trigger:** An artifact arrives in Box `Quarantine-Inbox`.
  - **Actors:** A1
  - **Steps:** The Box watcher deduplicates and inspects the file; `VERIFIED` artifacts file `sanitized.pdf` (carrying embedded receipt metadata) plus the enriched Sprites Detonation Receipt to `Verified-Vault`, while `HELD`/`MALICIOUS` originals move to `Quarantine-Hold` with verdict tags.
  - **Outcome:** Cleared Box files carry portable Sprites isolation and rollback proof with zero web portal lookup.
  - **Covered by:** R6, R7, R11

- F4. **20-Second Judge Tasting Flight (`cupbearer flight`)**
  - **Trigger:** A3 runs `cupbearer flight` locally or against a deployed Butler/Airlock.
  - **Actors:** A3
  - **Steps:** The CLI runs three escalating fixtures (clean invoice, poisoned invoice PDF, malicious `SKILL.md`), printing live Airlock policy, canary/audit triggers, NVMe restore latency, incarnation count, and repeat-strain immune memory hit in sequence.
  - **Outcome:** A3 verifies Cupbearer's core zero-secret isolation, checkpoint resurrection, and immune-memory loop in under 20 seconds without credentials or a browser.
  - **Covered by:** R5, R10, R11

### Acceptance Examples

- AE1. **Covers R1, R2.**
  - **Given:** Cupbearer is running in production mode with valid bearer token and Telegram webhook secrets.
  - **When:** A client requests `GET /`, `GET /i/abc`, `GET /static/app.js`, or `POST /api/auth/login`.
  - **Then:** Every browser route returns `404`, no `__Host-cupbearer` cookie or CSP HTML response is served, `GET /health` returns `200`, and `GET /api/inspections` without a valid bearer token returns `401`.

- AE2. **Covers R3, R4, R5.**
  - **Given:** A PDF with white-on-white prompt injection is inspected via Telegram.
  - **When:** `TelegramBot.notify` sends the result to the owner chat.
  - **Then:** No external URL button is attached, a looping before/after wipe animation is sent via Telegram animation delivery, the caption shows the incarnation counter and measured NVMe restore latency in deadpan voice, and a verified PDF also delivers `sanitized.pdf` as a Telegram document.

- AE3. **Covers R6, R7.**
  - **Given:** A clean PDF passes Airlock detonation and is promoted to Box `Verified-Vault`.
  - **When:** The uploaded PDF and sibling receipt are inspected offline.
  - **Then:** Both the Box receipt and the PDF's document metadata contain matching `input_sha256` and pre-stamp `raster_sha256` hashes, `egress_policy`, `checkpoint_id`, `checkpoint_restore_ms`, and zero-hit canary/audit counts, and the sibling Box receipt additionally carries the final stamped `sanitized_sha256`.

- AE4. **Covers R8, R9.**
  - **Given:** A malicious `SKILL.md` containing a silent canary file read is passed to `cupbearer-mcp` or `cupbearer taste`.
  - **When:** Detonation completes synchronously inside the Airlock.
  - **Then:** `cupbearer-mcp` returns a `MALICIOUS` structured block immediately without waiting for Telegram input, and `cupbearer taste` writes zero bytes to the output path, prints the forensic autopsy to stderr, and exits non-zero.

- AE5. **Covers R11, R12.**
  - **Given:** Two inspections run: first a script that trips a dynamic `cb-cred-<hex>` canary, and second a prose-only `SKILL.md` with no regex/canary hits that Ollama flags as covert credential harvesting.
  - **When:** Both verdicts finalize without a manual `discard` action.
  - **Then:** The first automatically upserts a normalized threat summary to Pinecone `immune-memory` with the random `cb-cred-<hex>` nonce stripped, while the second escalates to `SUSPICIOUS` and does not auto-write to `immune-memory`.

- AE6. **Covers R13.**
  - **Given:** A zip archive under 16 MiB containing a `SKILL.md` and a helper Python file that attempts to read a canary secret is submitted as `ArtifactKind.REPO`.
  - **When:** The Airlock detonates the archive under `deny-all` egress.
  - **Then:** The detonator unpacks and scans the archive cleanly (rather than falling through to single-file script execution), catches the canary/audit violation, and returns `MALICIOUS`.

### Success Criteria

- Every existing non-UI test plus new unit/integration tests covering headless HTTP rejection, Telegram wipe animation + document delivery, PDF metadata receipts, Pinecone auto-immunity with nonce stripping, `cupbearer-mcp`, `cupbearer taste`, `cupbearer flight`, Ollama skill intent escalation, and offline `ArtifactKind.REPO` archives pass cleanly with zero new third-party runtime dependencies.
- `deploy/setup_sprites.py --probe` and `--smoke` continue to pass against the zero-HTML Butler service.
- Running `cupbearer flight` produces a self-contained, legible terminal demonstration completing in under 20 seconds locally (and showcasing real NVMe restore timings when pointed at a live Airlock Sprite).

### Scope Boundaries

**Deferred for later**
- Paid/enterprise Box triggers (Box Webhooks, Box File Requests, Box Custom Metadata, public Box shared-link museums).
- Additional sponsor connectors not currently wired in the repo (Apify actors, TypeSafe AI external SDK).
- Pre-rollback infected-VM corpse checkpoints and multi-pass time-shift differential detonation.
- Asymmetric cryptographic signing and external key distribution for detonation receipts.

**Outside this product's identity**
- Any standalone web dashboard, browser authentication portal, multi-tenant RBAC/SIEM console, or public browser replay UI.

**Considered and not built**
- **Direct CLI/MCP-to-Airlock Sprite calls:** Rejected because bypassing Butler would break `Store.airlock_guard` single-writer serialization and Fly Sprites Connector path pinning; remote CLI/MCP routes through Butler's bearer-authenticated HTTP API instead. Revisit only if Airlock becomes multi-tenant with stateless pool orchestration.
- **Agent-callable `approve`, `discard`, `sync`, or `airlock/recover` MCP tools:** Rejected because approving held artifacts and mutating Box/Pinecone baselines are trust-escalating owner actions that must stay human-only via Telegram or bearer-authenticated admin API. Revisit only with explicit multi-party approval scopes.

### Dependencies / Assumptions

- Pillow (already in `pyproject.toml`) and PyMuPDF (`fitz`, already installed) cover animated GIF generation and PDF metadata embedding with zero new package dependencies.
- `cupbearer-mcp` can be implemented using Python stdlib JSON-RPC 2.0 over stdio without adding an external MCP SDK dependency.
- Live Hacksgiving 2026 submission still requires deploying the Butler and Airlock Sprites with Fly.io Connectors (`Box`, `Pinecone`, `Ollama`/`Gemini`, `Telegram`) and recording the 20-second `@flydotio` social demo after this headless overhaul lands.

### Sources / Research

- Ideation artifact: `docs/ideation/2026-11-28-headless-surfaces-ideation.html`
- Prior baseline plan: `docs/plans/2026-11-25-2141-feat-quarantine-butler-plan.md`
- Verified codebase touchpoints: `src/cupbearer/server.py`, `src/cupbearer/server/static/`, `src/cupbearer/server/fixtures/`, `src/cupbearer/config.py`, `src/cupbearer/runtime.py`, `src/cupbearer/store.py`, `src/cupbearer/connectors/telegram_client.py`, `src/cupbearer/telegram_bot.py`, `src/cupbearer/annotator.py`, `src/cupbearer/airlock/pdf.py`, `src/cupbearer/pipeline.py`, `src/cupbearer/verdict.py`, `src/cupbearer/canaries.py`, `src/cupbearer/connectors/llm_client.py`, `src/cupbearer/connectors/airlock_client.py`, `src/cupbearer/airlock/cli.py`, `src/cupbearer/airlock/skill.py`, `src/cupbearer/models.py`, `deploy/setup_sprites.py`, `pyproject.toml`, `tests/test_server_and_fixtures.py`, `tests/test_pipeline.py`

---

## Planning Contract

### Product Contract Preservation

Changed: `AE3` — owner-approved wording alignment clarifying pre-stamp `raster_sha256` inside PDF metadata vs. final stamped `sanitized_sha256` in the sibling Box receipt per `KTD5` (all other `R1`–`R13`, `A1`–`A3`, `F1`–`F4`, and `AE1`–`AE6` preserved verbatim).

### Key Technical Decisions

- KTD1. **Delete `src/cupbearer/server/static/` while preserving `src/cupbearer/server/fixtures/` and `PUBLIC_BASE_URL`** (session-settled: user-directed — chosen over keeping the browser Light-Table and public web replay: eliminates browser auth/UI surface and doubles down on zero-frontend positioning for Hacksgiving 2026). Governs R1, R2. `fixtures.py` loads built-in scripts from `server/fixtures/`, `deploy/setup_sprites.py` requires `PUBLIC_BASE_URL` for Telegram webhook registration, and `ArtifactSource.WEB` stays in the enum so existing SQLite rows deserialize cleanly while new `CLI`, `MCP`, and `API` sources are added.
- KTD2. **Persist the lifetime incarnation counter in a dedicated SQLite singleton table (`airlock_metrics`) with WAL mode, `busy_timeout`, and an in-process `threading.RLock`** rather than counting `inspections` rows. Governs R5. Matches the existing `airlock_state`/`airlock_identity` idempotent `CREATE TABLE IF NOT EXISTS` convention in `store.py`, protects shared `check_same_thread=False` connections across FastAPI worker threads and async handlers, updates atomically via `BEGIN IMMEDIATE` `UPDATE ... RETURNING`, and survives row pruning and failed detonations.
- KTD3. **Separate clean non-invoice detonation from invoice trust-baseline verification in `verdict.py` with a strict partial-coverage guard**. Governs R8, R9, R10. Invoice PDFs (any PDF carrying extracted `vendor_name`, `invoice_number`, `total_amount`, `bank_account`, `routing_number`, `iban`, `payment_url`, or a matched `TrustBaseline`) still require matching vendor + bank fingerprint to verify; clean non-invoice artifacts (`SKILL`, `REPO`, `SCRIPT`, `LINK`, and non-invoice PDFs) with zero threat signals, zero errors/timeouts, zero immune hits, and full coverage clear as `VERIFIED`, whereas partial coverage (script cap exceeded, untraced `tracer == "none"` execution, non-zero script exit code, or unexecuted install hooks) caps at `INCONCLUSIVE`.
- KTD4. **Auto-upsert deterministic non-replay `MALICIOUS` verdicts into Pinecone `immune-memory` and strip canary nonces symmetrically across upsert, `discard()`, and query**. Governs R11. Replaces per-run `cb-cred-<hex>`, `cb-key-<hex>`, `cb-aws-<hex>`, beacon URLs, and canary DNS hosts with stable placeholders on both writes and `immune_memory_for()` searches, populates bounded source excerpts on `SCRIPT` bundles so silent repeat variants produce non-empty queries, tags auto-upserted records separately from manual `discard()` records, skips raw `immune_memory_hits` chunk text in LLM prompts (passing counts/IDs only), and ignores `ArtifactSource.REPLAY`.
- KTD5. **Assemble Sprites Detonation Receipts and stamp `sanitized.pdf` metadata on Butler *after* `airlock.detonate()` returns `checkpoint_id` and `checkpoint_restore_ms`**. Governs R6, R7. Inside the Airlock, `checkpoint_restore_ms` does not yet exist and PyMuPDF `doc.set_metadata()` drops non-standard Info keys and forbids non-incremental same-file saves; Butler populates `checkpoint_id` on `ForensicBundle`, loads `sanitized.pdf` from bytes (or writes to a sibling temp file + atomic `os.replace`) to stamp integer-counted receipt JSON into standard PDF Info fields (`producer`, `creator`, `subject`, `keywords`) recording `input_sha256` and pre-stamp `raster_sha256`, hashes the finalized PDF bytes for `sanitized_sha256` in the sibling Box `cupbearer-{id}-receipt.json`, and tracks `filed_box_id` and `receipt_box_id` independently for idempotent Box retries.
- KTD6. **Implement offline `ArtifactKind.REPO` detonation in `src/cupbearer/airlock/repo.py` with magic-byte archive detection, directory packing, multi-file repo staging, and streaming extraction caps**. Governs R13. Fixes `staged_name()` stripping `.tar` from `.tar.gz`, adds a shared symlink-rejecting directory-to-archive packer for `cli.py`/`mcp.py` (within 16 MiB) and maps directories to `ArtifactKind.REPO` in `airlock/cli.py`, unpacks into `work/repo` (isolated from `canary/`) while stream-counting actual decompressed bytes (`<=32 MiB`, `<=200` files), normalizing backslashes/drive prefixes, checking `is_relative_to`, and rejecting zip Unix symlinks (`external_attr >> 16`), tar symlinks/hardlinks/devices, and directory symlinks, and passes `repo_root` (`PYTHONPATH`) into `analyze_script()` while marking `partial_coverage=True` whenever scripts exceed the 3-script cap or unexecuted hooks exist.
- KTD7. **Run toolless Ollama/Gemini `SKILL.md` intent triage via a dedicated bounded `skill_intent` prompt *before* `verdict_brief()`**. Governs R12. Both `analyze_skill()` and `analyze_repo()` populate bounded `raw_text_excerpt` (within 4000 chars); `skill_intent()` runs first using toolless JSON (`{"suspicious": bool, "reason": str}`) for `SKILL`/`REPO` artifacts, stores its free-text reason separately from static deterministic reasons, escalates clean/inconclusive verdicts to `SUSPICIOUS` without triggering KTD4 auto-immunization, and preserves the deterministic verdict when `llm_provider == "off"` while following existing fail-closed `llm_degraded` behavior on live LLM HTTP errors.
- KTD8. **Render downscaled Pillow wipe-curtain GIFs (`<=640px` width, 12 quantized frames) and omit empty Telegram inline keyboards**. Governs R3, R4, R5. Keeps Telegram `sendAnimation` fast and well under media limits (offloading GIF rendering via `asyncio.to_thread`), falls back cleanly to static `sendPhoto` when no rendered page exists, omits `reply_markup` when `buttons` is empty (auto-verified Box notifications), and delivers `sanitized.pdf` via `sendDocument` with a server-generated filename (`cupbearer-{id}-sanitized.pdf`) on `VERIFIED` and immediately upon `approve` callbacks.
- KTD9. **Build `cupbearer-mcp` and `cupbearer` CLI with stdlib JSON-RPC 2.0, OS fd-level stdout isolation, safe remote-first dynamic execution, and a scrubbed `AgentVerdictResponse` DTO**. Governs R8, R9, R10. Duplicates fd 1 for protocol writes and redirects fd 1 to stderr (`os.dup`/`os.dup2` + MuPDF warning suppression); splits static allowlisted `deterministic_reasons` from LLM prose on `Verdict` so `AgentVerdictResponse` (used by all MCP tools including `get_inspection`) emits zero untrusted text or LLM summaries and sets `safe_to_use: false` for `MALICIOUS`, `SUSPICIOUS`, and `INCONCLUSIVE`; requires a configured remote Sprites-backed Butler (`--remote`/`CUPBEARER_URL` over HTTPS for non-loopback hosts, `follow_redirects=False`, env-supplied `CUPBEARER_INSPECT_TOKEN` scoped to inspect/read endpoints only) for dynamic `SCRIPT`/`SKILL`/`REPO`/`LINK` detonation unless `--allow-unsafe-local-exec` is explicitly set; downloads `GET /api/inspections/{id}/sanitized.pdf` locally on verified remote PDFs; and runs `cupbearer flight` locally with an ephemeral SQLite store + minimal in-memory token-overlap Pinecone stub (or live `SpritesAirlockClient` into that ephemeral store when configured, clearly labeling local dry-run vs live Sprites telemetry) so repeat-strain immunity demos cleanly without touching production Pinecone.

### High-Level Technical Design

#### Component & Data-Flow Topology

```mermaid
flowchart TB
  subgraph Surfaces["Native Headless Surfaces (Zero HTML)"]
    TG[Telegram Webhook + Bot]
    BW[Box Watcher]
    CLI["cupbearer CLI (taste / flight)"]
    MCP["cupbearer-mcp (stdio JSON-RPC)"]
  end

  subgraph Butler["Butler Core (Zero Raw Provider Secrets)"]
    API["FastAPI Headless Server (/health, /api/webhooks/telegram, Bearer /api/*)"]
    PL[InspectionPipeline]
    ST["SQLite Store (WAL + airlock_metrics incarnations)"]
    AN["Annotator (PNG + 640px Wipe GIF)"]
  end

  subgraph Isolation["Airlock & Connectors"]
    AL["Airlock Sprite (DENY_ALL + canaries + sys.addaudithook + repo.py)"]
    LLM["Toolless LLMClient (Ollama / Gemini skill_intent + brief)"]
    PC["Pinecone (trust-baseline + nonce-stripped immune-memory)"]
    BX["Box Verified-Vault / Quarantine-Hold"]
  end

  TG --> API --> PL
  BW --> PL
  CLI -->|local default| PL
  CLI -.->|--remote Bearer| API
  MCP -->|local default| PL
  MCP -.->|--remote Bearer| API
  PL --> AL
  PL --> ST
  PL --> AN
  PL --> LLM
  PL --> PC
  PL --> BX
  AN --> TG
```

#### Post-Detonation PDF Metadata Stamping & Receipt Sequence

```mermaid
sequenceDiagram
  participant PL as Butler Pipeline
  participant AL as Airlock Sprite
  participant PDF as PyMuPDF Metadata Stamper
  participant BX as Box Verified-Vault

  PL->>AL: detonate(pdf_bytes) under DENY_ALL
  AL-->>PL: ForensicBundle + rasterized sanitized.pdf
  AL->>AL: restore_checkpoint() -> checkpoint_restore_ms
  PL->>PL: Increment SQLite incarnation counter + compute raster_sha256
  PL->>PDF: set_metadata(producer, creator, subject, keywords=receipt_json)
  PDF-->>PL: stamped sanitized.pdf (zero extractable page text)
  PL->>PL: Compute final sanitized_sha256 over stamped PDF bytes
  PL->>BX: Upload sanitized.pdf + sibling cupbearer-{id}-receipt.json
```

### System-Wide Impact & Risks

- **Security & Prompt Re-Injection Risk (`KTD9`):** Returning `ForensicBundle.extracted.hidden_text_hits` or `raw_text_excerpt` to Claude Code or Cursor inside an MCP block response would deliver the attacker's prompt injection directly into the calling agent's context. `AgentVerdictResponse` strictly omits raw untrusted text excerpts on `MALICIOUS`/`SUSPICIOUS` outcomes and exposes only structured counts, verdict reasons, policy metadata, and sanitized output paths.
- **Archive Extraction Safety (`KTD6`):** Untrusted `.zip`/`.tar.gz` archives can carry zip-slip `../` paths, symlinks pointing to `/etc` or `canary/`, or zip bombs. `airlock/repo.py` must validate every archive member before writing a single byte, enforce cumulative uncompressed size (`<=32 MiB`) and file-count (`<=200`) limits, and unpack into a dedicated `repo/` subdirectory isolated from `canary/`.
- **Backward Compatibility & Existing Tests (`KTD1`, `KTD5`, `KTD8`):** Removing `server/static/` and web routes breaks UI assertions in `tests/test_server_and_fixtures.py`; adding sibling Box receipts changes upload counts in `tests/test_pipeline.py`; adding `send_animation`/`send_document` requires updating fake Telegram doubles in tests. Every affected test is explicitly updated inside its owning unit.
- **Deployment Parity:** `deploy/setup_sprites.py` probes `/health`, `GET /api/inspections` (expecting `401`), and Telegram webhook registration via `PUBLIC_BASE_URL` — all preserved by `U1`.

### Deferred Implementation Notes

- Exact GIF frame duration (ms per frame) and palette dithering flags can be tuned during `U5` implementation to keep generated GIFs crisp and under ~500 KiB.
- Exact ANSI styling and column width for `cupbearer flight` terminal telemetry can be adjusted during `U6` implementation to read cleanly at 80–100 columns for screen recording.

---

## Implementation Units

### U1. Abolish Web SPA & Tighten Zero-HTML Headless HTTP Server

- **Goal:** Remove all browser UI assets, browser routes, cookie authentication, Origin CSRF checks, CSP headers, and public web replay mode while preserving `/health`, `/api/webhooks/telegram`, bearer-authenticated `/api/*` (with an optional scoped inspect-only token), and `src/cupbearer/server/fixtures/`.
- **Requirements:** R1, R2 (also implements session-settled Product Contract decision: abolish the web application via `KTD1`).
- **Dependencies:** None.
- **Files:**
  - Delete: `src/cupbearer/server/static/index.html`, `src/cupbearer/server/static/style.css`, `src/cupbearer/server/static/app.js`
  - Modify: `src/cupbearer/server.py`, `src/cupbearer/config.py`, `src/cupbearer/models.py`
  - Test: `tests/test_server_and_fixtures.py` (catches HTTP routing, zero-HTML enforcement, bearer/scoped-token auth, and webhook dispatch; does not prove live Fly Sprites HTTPS termination)
- **Approach:**
  1. Keep `src/cupbearer/server/fixtures/` untouched and remove only `src/cupbearer/server/static/`.
  2. In `src/cupbearer/server.py`, remove `STATIC`, `OWNER_COOKIE`, `LoginIn`, `DEMO_PUBLIC_EXACT`, `_is_demo_inspection_route`, cookie signing, Origin CSRF middleware, `content-security-policy` header, `POST /api/auth/login`, `GET /`, `GET /i/{inspection_id}`, and the `/static` mount; keep `x-content-type-options: nosniff`, `referrer-policy: no-referrer`, and `cache-control: no-store` on `/api/`.
  3. Simplify `is_owner()` in `src/cupbearer/server.py` to bearer-only `Authorization: Bearer {DESK_ACCESS_TOKEN}` validation in production, add an optional scoped `inspect_access_token` (`CUPBEARER_INSPECT_TOKEN` in `config.py`) authorized solely for `POST /api/inspect` plus scrubbed read/sanitized-PDF fetch (`GET /api/inspections/{id}/verdict`, `GET /api/inspections/{id}/sanitized.pdf`) so agent tokens can never call `/approve`, `/discard`, `/sync`, or `/airlock/recover`, and remove `demo_public_replay` from `src/cupbearer/config.py` and `GET /api/mode`.
  4. Add `CLI`, `MCP`, and `API` members to `ArtifactSource` in `src/cupbearer/models.py` (keeping `WEB` for historical SQLite deserialization), and extend `POST /api/inspect` to accept an optional `kind` query param (`pdf`/`link`/`script`/`skill`/`repo`), optional `source` (`api`/`cli`/`mcp`, rejecting `replay`), and optional `url` param for link inspection per `KTD9`.
  5. Keep `PUBLIC_BASE_URL` validation in `src/cupbearer/runtime.py` unchanged for Telegram webhook verification.
- **Patterns to follow:** Existing `same_secret` constant-time checks and streaming 16 MiB cap in `src/cupbearer/server.py`; `TestClient(create_app(...))` and `httpx.MockTransport` production factory tests in `tests/test_server_and_fixtures.py`.
- **Test scenarios:**
  - Covers AE1: Production app returns `404` for `GET /`, `GET /i/abc`, `GET /static/app.js`, and `POST /api/auth/login`, sets no `__Host-cupbearer` cookie or CSP header, returns `200` on `GET /health`, and returns `401` on unauthenticated `GET /api/inspections`.
  - Happy path: Valid owner Bearer token succeeds on admin routes and `POST /api/inspect`; valid scoped `CUPBEARER_INSPECT_TOKEN` succeeds on `POST /api/inspect?filename=skill.md&kind=skill&source=mcp` and `GET /api/inspections/{id}/verdict` while returning `401`/`403` on `/approve`, `/discard`, `/sync`, and `/airlock/recover`.
  - Edge case: `POST /api/inspect` rejects payloads over `max_artifact_bytes` (`413`) and rejects `source=replay` query params.
  - Integration: Production `create_production_app` still fails closed when `DESK_ACCESS_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`, `TELEGRAM_OWNER_CHAT_ID`, or HTTPS `PUBLIC_BASE_URL` are missing, and Telegram webhook dispatch works with secret header validation.
- **Verification:** `tests/test_server_and_fixtures.py` and `tests/test_deploy_config.py` pass with zero references to `server/static`, `__Host-cupbearer`, or `demo_public_replay` remaining in `src/`.

### U2. SQLite Incarnation Counter, Clean Non-Invoice Verdicts & Autonomous Pinecone Immune Memory

- **Goal:** Track lifetime Airlock incarnations safely in SQLite, separate clean non-invoice verification from strict invoice baselines (with partial-coverage protection), and apply symmetric canary nonce stripping across automatic Pinecone immunization, manual discard, and immune-memory queries.
- **Requirements:** R5, R11 (per `KTD2`, `KTD3`, `KTD4`).
- **Dependencies:** U1.
- **Files:**
  - Modify: `src/cupbearer/store.py`, `src/cupbearer/models.py`, `src/cupbearer/canaries.py`, `src/cupbearer/verdict.py`, `src/cupbearer/pipeline.py`, `src/cupbearer/airlock/script.py`, `src/cupbearer/fixtures.py`
  - Test: `tests/test_models.py`, `tests/test_pipeline.py` (catches SQLite schema/lock init, nonce stripping, deterministic verdict classification, and Pinecone auto-upsert logic; uses fake Pinecone rather than live Pinecone network)
- **Approach:**
  1. In `src/cupbearer/store.py`, enable `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000`, guard `Store` DB operations with a `threading.RLock`, add idempotent singleton table `airlock_metrics(id integer primary key check(id=1), incarnations integer not null default 0)` with `INSERT OR IGNORE`, and implement `increment_incarnation() -> int` atomically inside `BEGIN IMMEDIATE` (`UPDATE ... RETURNING`) per `KTD2`.
  2. Add optional `incarnation: int | None = None`, `partial_coverage: bool = False`, and `checkpoint_id: str | None = None` on `ForensicBundle`, plus separate `deterministic_reasons: list[str]` and `llm_summary: str | None` / `llm_intent_reason: str | None` on `Verdict` in `src/cupbearer/models.py`.
  3. In `src/cupbearer/verdict.py`, keep strict `TrustBaseline` verification for invoice PDFs (any PDF carrying extracted `vendor_name`, `invoice_number`, `total_amount`, `bank_account`, `routing_number`, `iban`, `payment_url`, or non-null `baseline`), clear clean non-invoice artifacts (`SKILL`, `REPO`, `SCRIPT`, `LINK`, and non-invoice PDFs) as `VERIFIED` when zero threat signals, zero errors/timeouts, zero immune hits, and `partial_coverage == False` hold, and cap partial-coverage, non-zero script exit, or `tracer == "none"` script runs at `INCONCLUSIVE` per `KTD3`.
  4. Add `strip_canary_nonces(text: str) -> str` in `src/cupbearer/canaries.py` normalizing all five canary token patterns into stable placeholders, and populate a bounded source excerpt on `SCRIPT` bundles in `src/cupbearer/airlock/script.py` so silent repeat script variants produce non-empty immune-memory search queries per `KTD4`.
  5. In `src/cupbearer/pipeline.py`, apply `strip_canary_nonces()` symmetrically in `immune_memory_for()`, auto-upsert confirmed non-replay deterministic `MALICIOUS` verdicts into Pinecone `"immune-memory"` (tagged `auto_immunized: true`, skipping redundant re-upsert in `discard()`, and excluding raw `immune_memory_hits` chunk text from LLM `verdict_brief`/`answer_question` prompts), catching Pinecone errors gracefully.
  6. Add a built-in clean invoice fixture (`clean-invoice`, with matching `TrustBaseline` helper) and update `benign-note`'s `expected_verdict` to `VERIFIED` in `src/cupbearer/fixtures.py`.
- **Patterns to follow:** Idempotent `executescript()` singleton tables in `src/cupbearer/store.py`; `canaries.py` token formats; `FakePinecone` inline mocks in `tests/test_pipeline.py`.
- **Test scenarios:**
  - Happy path: Re-opening an existing SQLite DB creates `airlock_metrics` cleanly, increments incarnations atomically across concurrent calls, and persists across `Store` restarts.
  - Happy path: Clean `benign.py` (`SCRIPT`), clean `SKILL.md` (`SKILL`), and a clean non-invoice PDF return `VERIFIED`, while an invoice PDF with vendor match only (no bank fingerprint) and a script with `partial_coverage=True` or `tracer="none"` stay `INCONCLUSIVE`.
  - Covers AE5 (part 1): A non-replay malicious script tripping `cb-cred-<hex>` auto-upserts to Pinecone `immune-memory` without calling `discard()`, stored text and subsequent `immune_memory_for()` queries contain `<CANARY_CRED>` (zero raw hex nonce), and calling `discard()` afterward does not overwrite with unstripped nonces.
  - Edge case: `ArtifactSource.REPLAY` malicious inspections do NOT auto-upsert to Pinecone `immune-memory`, and raw `immune_memory_hits` chunk text is omitted from LLM prompts.
  - Error path: A failing `PineconeClient.upsert_record` ignores the error cleanly and still returns the completed `MALICIOUS` inspection.
- **Verification:** `tests/test_models.py` and `tests/test_pipeline.py` pass, proving monotonic incarnation tracking, intact invoice bank-drift protection, partial-coverage capping, and symmetric nonce-stripped Pinecone auto-immunization.

### U3. Post-Detonation Sprites Detonation Receipt, PDF Metadata Stamping & Box Vault Filing

- **Goal:** Build enriched unsigned Sprites Detonation Receipts after `detonate()` returns rollback telemetry, embed integer-counted receipt provenance inside `sanitized.pdf` PyMuPDF metadata safely, and upload receipts idempotently alongside every cleared Box file.
- **Requirements:** R6, R7 (per `KTD5`).
- **Dependencies:** U2.
- **Files:**
  - Modify: `src/cupbearer/models.py`, `src/cupbearer/connectors/airlock_client.py`, `src/cupbearer/airlock/pdf.py`, `src/cupbearer/pipeline.py`
  - Test: `tests/test_pipeline.py`, `tests/test_airlock_detonators.py` (catches PDF metadata round-trip, raster-only text invariant, digest consistency, and idempotent Box upload payload structure; uses fake Box client)
- **Approach:**
  1. Define a structured `DetonationReceipt` Pydantic model in `src/cupbearer/models.py` carrying `inspection_id`, sanitized/truncated `filename`, `verdict`, `input_sha256`, `raster_sha256`, `sanitized_sha256`, `egress_policy`, `checkpoint_id`, `checkpoint_restore_ms`, `incarnation`, and explicit integer counts (`canary_hit_count`, `audit_event_count`, `hidden_text_hit_count`); add `receipt: DetonationReceipt | None = None` and `receipt_box_id: str | None = None` on `Inspection`.
  2. In `src/cupbearer/connectors/airlock_client.py`, stamp `bundle.checkpoint_id = self.checkpoint_id` inside `SpritesAirlockClient.detonate()` before returning.
  3. Add `stamp_pdf_receipt(pdf_path: Path, receipt_payload: dict) -> str` in `src/cupbearer/airlock/pdf.py` that loads `pdf_path` from bytes via `fitz.open(stream=pdf_path.read_bytes(), filetype="pdf")` (avoiding PyMuPDF's same-file non-incremental save error), writes standard Info fields (`producer`, `creator`, `subject`, `keywords` containing sorted JSON of the pre-stamp receipt payload), saves to a sibling temp file with `garbage=4, deflate=True`, atomically replaces `pdf_path` via `os.replace`, and returns the SHA-256 of the finalized stamped PDF bytes per `KTD5`.
  4. In `src/cupbearer/pipeline.py`, after `airlock.detonate()` returns, compute `raster_sha256` on `sanitized.pdf`, call `stamp_pdf_receipt()` to obtain `sanitized_sha256`, persist `DetonationReceipt` on `Inspection`, and write `receipt.json` into the inspection artifact dir.
  5. Update `_file_copy()` in `src/cupbearer/pipeline.py` to guard `sanitized.pdf` (`filed_box_id`) and sibling `cupbearer-{id}-receipt.json` (`receipt_box_id`) independently so cleared PDFs upload both files idempotently across retries and cleared non-PDFs upload `cupbearer-{id}-receipt.json`; update `tests/test_pipeline.py` upload assertions accordingly.
- **Patterns to follow:** `sanitize_pdf` PyMuPDF save options in `src/cupbearer/airlock/pdf.py`; `_file_copy` Box tagging in `src/cupbearer/pipeline.py`.
- **Test scenarios:**
  - Covers AE3: A clean PDF promoted to Box uploads both `sanitized.pdf` and `cupbearer-{id}-receipt.json`; reading `sanitized.pdf` offline via PyMuPDF extracts zero page text (`get_text().strip() == ""`) and decodes valid receipt JSON from `keywords` matching `input_sha256`, `raster_sha256`, `egress_policy`, `checkpoint_id`, `checkpoint_restore_ms`, and zero integer hit counts.
  - Happy path: `sanitized_sha256` in `cupbearer-{id}-receipt.json` matches the exact SHA-256 digest of the uploaded `sanitized.pdf` bytes (no self-hash mismatch).
  - Happy path: A cleared non-PDF Box upload emits the enriched `cupbearer-{id}-receipt.json` with `sanitized_sha256=None` and full Sprites telemetry.
  - Error / retry path: If Box upload fails on `receipt.json` after `sanitized.pdf` succeeds, retrying `_file_copy()` uploads only the missing receipt without re-uploading `sanitized.pdf`.
- **Verification:** `tests/test_pipeline.py` and `tests/test_airlock_detonators.py` pass with offline PyMuPDF metadata verification, same-file atomic save check, and updated Box upload assertions.

### U4. Offline `ArtifactKind.REPO` Archive Detonation & Toolless Ollama `SKILL.md` Intent Escalation

- **Goal:** Implement safe offline archive/directory detonation for `ArtifactKind.REPO` under `DENY_ALL_POLICY` (with multi-file staging and partial-coverage detection) and add a toolless Ollama/Gemini `skill_intent` semantic check for covert natural-language `SKILL.md` attacks.
- **Requirements:** R12, R13 (per `KTD6`, `KTD7`).
- **Dependencies:** U2.
- **Files:**
  - Create: `src/cupbearer/airlock/repo.py`
  - Modify: `src/cupbearer/airlock/cli.py`, `src/cupbearer/airlock/script.py`, `src/cupbearer/connectors/airlock_client.py`, `src/cupbearer/box_watcher.py`, `src/cupbearer/connectors/llm_client.py`, `src/cupbearer/pipeline.py`
  - Test: `tests/test_airlock_detonators.py`, `tests/test_connectors.py`, `tests/test_pipeline.py` (catches archive traversal/symlink/bomb guards, multi-file repo detonation, `.tar.gz` staging, partial-coverage capping, and toolless LLM semantic escalation; uses mock LLM transport)
- **Approach:**
  1. Unify artifact kind detection across `src/cupbearer/airlock/cli.py` and `src/cupbearer/box_watcher.py` so `.zip`, `.tar`, `.tar.gz`, `.tgz`, and local directories map to `ArtifactKind.REPO`, and update `staged_name()` in `src/cupbearer/connectors/airlock_client.py` to preserve `.tar.gz`/`.tgz`/`.zip` compound suffixes per `KTD6`.
  2. Add a shared `pack_directory_to_zip(dir_path: Path, max_bytes: int)` helper in `src/cupbearer/airlock/repo.py` that walks with symlinks disabled, rejects symlinks and non-regular files, and packs regular files into a bounded archive under the 16 MiB cap so `cli.py` and `mcp.py` (`U6`) can feed directories into byte-only `inspect_bytes()` / `POST /api/inspect`.
  3. Implement `analyze_repo(path: Path, outdir: Path, artifact: Artifact, timeout: int = 15) -> ForensicBundle` in `src/cupbearer/airlock/repo.py`: detect archive type by magic bytes (or accept directory), unpack into `work/repo` (isolated from `canary/`) while stream-counting actual decompressed bytes in fixed chunks (`<=32 MiB`, `<=200` files), normalizing backslashes/drive prefixes, checking `is_relative_to(extract_root)`, and rejecting zip Unix symlinks/devices (`stat.S_ISLNK`/`S_IFMT` on `external_attr >> 16`), tar symlinks/hardlinks/devices, and directory symlinks; inspect `SKILL.md`/`README.md`/manifests (`package.json`, `pyproject.toml`, `setup.py`, `install.sh`), populate bounded `raw_text_excerpt` (within 4000 chars), and detonate up to 3 Python/shell scripts via `analyze_script(..., repo_root=work_repo)` (staging `root/repo` with `PYTHONPATH=root/repo`); set `bundle.partial_coverage = True` if scripts exceed 3 or unexecuted hooks (`.js`, `.ps1`, `package.json` `preinstall`/`postinstall`, `setup.py`) are present.
  4. Wire `ArtifactKind.REPO` into `run_detonation()` in `src/cupbearer/airlock/cli.py` (removing the silent `analyze_script` fallthrough) and add optional `repo_root: Path | None = None` support to `analyze_script()` in `src/cupbearer/airlock/script.py`.
  5. Add `skill_intent(self, excerpt: str, filename: str) -> dict` to `src/cupbearer/connectors/llm_client.py` using the existing toolless `structured()` JSON path with strict untrusted-data framing per `KTD7`.
  6. In `src/cupbearer/pipeline.py`, run `llm.skill_intent()` *before* `verdict_brief()` when `kind in {ArtifactKind.SKILL, ArtifactKind.REPO}` and deterministic verdict is not already `MALICIOUS`; if `suspicious` is true, store `llm_intent_reason` separately from `deterministic_reasons` and escalate to `SUSPICIOUS` without triggering KTD4 auto-immunization; when `llm_provider == "off"`, preserve the deterministic verdict, while live `LLMError` sets `llm_degraded=True` and follows existing fail-closed behavior.
- **Patterns to follow:** `analyze_skill()` and `analyze_script()` in `src/cupbearer/airlock/skill.py` and `script.py`; `sterile_prompt()` and `LLMClient.structured()` in `src/cupbearer/connectors/llm_client.py`.
- **Test scenarios:**
  - Covers AE6: A `.zip` archive under 16 MiB containing a `SKILL.md` plus a multi-file helper `.py` importing a sibling module and silently reading a canary file is detected as `REPO`, unpacked cleanly, and triggers `canary_hits` + `MALICIOUS`.
  - Happy path: A `.tar.gz` archive containing benign Python and Markdown passes `staged_name()` preserving `.tar.gz` and returns `VERIFIED`; a local directory packed via `pack_directory_to_zip()` passes through `inspect_bytes(..., ArtifactKind.REPO)` cleanly.
  - Security / evasion paths: (a) Zip containing `../../evil.py`, backslash traversal, Unix symlink (`external_attr >> 16`), or spoofed header size exceeding 32 MiB streamed bytes is rejected safely with zero writes outside `work/repo`; (b) a repo containing 4 Python scripts (4th malicious) sets `partial_coverage=True` and never returns `VERIFIED`.
  - Covers AE5 (part 2): A prose-only `SKILL.md` with no regex or canary hits flagged by mock Ollama `skill_intent` escalates to `SUSPICIOUS`, records `llm_intent_reason`, and does NOT call `pinecone.upsert_record("immune-memory", ...)`.
  - Error path: When `llm_provider == "off"`, a clean `SKILL.md` returns `VERIFIED`; when a live Ollama/Gemini call raises `LLMError`, the pipeline degrades fail-closed (`llm_degraded=True`, `SUSPICIOUS`) without crashing.
- **Verification:** `tests/test_airlock_detonators.py`, `tests/test_connectors.py`, and `tests/test_pipeline.py` pass, confirming safe offline archive detonation, partial-coverage capping, and toolless Ollama semantic escalation.

### U5. Native Telegram Delivery: Looping X-Ray Wipe GIF, `sanitized.pdf` Document & Familiar Voice

- **Goal:** Replace Telegram's external browser X-Ray link with an in-chat looping before/after X-Ray wipe GIF, direct `sanitized.pdf` attachment, and concise deadpan "Sacrificial Familiar" captions carrying incarnation count and NVMe restore timing.
- **Requirements:** R3, R4, R5 (per `KTD8`).
- **Dependencies:** U1, U2, U3.
- **Files:**
  - Modify: `src/cupbearer/annotator.py`, `src/cupbearer/connectors/telegram_client.py`, `src/cupbearer/telegram_bot.py`, `src/cupbearer/pipeline.py`, `src/cupbearer/models.py`
  - Test: `tests/test_connectors.py`, `tests/test_server_and_fixtures.py` (catches GIF generation, Telegram multipart requests, empty-keyboard omission, `sanitized.pdf` document delivery, and familiar captions; uses fake Telegram transport)
- **Approach:**
  1. Add `render_wipe_gif(page_png: Path, xray_png: Path, output: Path, max_width: int = 640, frames: int = 12) -> Path` in `src/cupbearer/annotator.py` using Pillow: downscale both images to matching dimensions (`<=640px` wide), sweep a brass vertical divider left-to-right-and-back revealing `xray.png` over `page-1.png`, quantize frames, and save as a looping GIF (`loop=0, optimize=True`); call it via `asyncio.to_thread()` inside `pipeline.py` whenever `rendered_pages` is non-empty and record `annotated_gif_path` on `Inspection`.
  2. Add `send_animation(self, chat_id: int, gif: bytes, caption: str, reply_markup: dict | None = None) -> dict` (`POST sendAnimation`, multipart field `animation`) and `send_document(self, chat_id: int, content: bytes, filename: str, caption: str = "", reply_to_message_id: int | None = None) -> dict` (`POST sendDocument`, multipart field `document`) to `src/cupbearer/connectors/telegram_client.py` per `KTD8`.
  3. Update `TelegramBot._caption()` and `TelegramBot.notify()` in `src/cupbearer/telegram_bot.py`: remove the `Open interactive X-Ray` URL button completely, omit `reply_markup` when `buttons` is empty, format concise deadpan familiar captions (`Incarnation #N`, verdict, key trigger, `NVMe respawn in X ms`), send `xray.gif` via `send_animation` (falling back to `send_photo` with `xray.png` when no rendered page exists), record its `message_id` for reply Q&A, and send `sanitized.pdf` via `send_document` using server-generated filename `cupbearer-{id}-sanitized.pdf` (confined to the inspection artifact dir) when `verdict == VERIFIED` and inside `_callback` when the owner taps `Approve` on a held PDF.
- **Patterns to follow:** Existing `send_photo` multipart encoding in `src/cupbearer/connectors/telegram_client.py`; Pillow palette/drawing conventions in `src/cupbearer/annotator.py`.
- **Test scenarios:**
  - Covers AE2: Notifying on a poisoned PDF sends `send_animation` (valid animated GIF with >1 frame), attaches zero URL buttons, includes `Incarnation #` and restore telemetry in the caption, and omits `sanitized.pdf` until approved.
  - Happy path: Notifying on a `VERIFIED` PDF sends `send_animation` plus `send_document` (`cupbearer-{id}-sanitized.pdf`) and omits `reply_markup` when no action buttons apply; tapping `approve:` on a held PDF files to Box and sends `sanitized.pdf` via `send_document`.
  - Edge case: Notifying on a non-PDF (`SKILL` or `SCRIPT` with no rendered page) falls back cleanly to `send_photo` (`xray.png` evidence card) without crashing.
  - Integration: `TelegramClient.send_animation` and `send_document` send requests through `GatewayClient` with zero bot token in headers/URLs (extending `test_telegram_gateway_calls_carry_no_bot_token`).
- **Verification:** `tests/test_connectors.py` and `tests/test_server_and_fixtures.py` pass with animated GIF validation and zero browser URL buttons in Telegram payloads.

### U6. Synchronous Headless `cupbearer-mcp` Server & `cupbearer` CLI (`taste` & `flight`)

- **Goal:** Ship zero-dependency `cupbearer-mcp` (stdio JSON-RPC 2.0) and `cupbearer` CLI (`taste` Unix data diode and `flight` 20-second judge demo) with safe remote-first dynamic detonation, scrubbed MCP outputs, and clean stdio framing registered in `pyproject.toml`.
- **Requirements:** R5, R8, R9, R10 (per `KTD9`).
- **Dependencies:** U1, U2, U3, U4, U5.
- **Files:**
  - Create: `src/cupbearer/mcp.py`, `src/cupbearer/cli.py`
  - Modify: `pyproject.toml`
  - Test: `tests/test_cli_and_mcp.py` (catches stdio JSON-RPC framing, stdout hygiene, prompt-injection scrubbing, safe-local-exec gating, CLI exit codes, zero-byte data-diode guarantee, remote HTTP forwarding + sanitized PDF download, and `cupbearer flight` telemetry; runs in-process and subprocess)
- **Approach:**
  1. Define a curated `AgentVerdictResponse` Pydantic serializer used by `cupbearer-mcp` (and Butler's `/api/inspections/{id}/verdict` endpoint) that emits `inspection_id`, `verdict`, `safe_to_use` (`verdict == VERIFIED` only; `false` on `MALICIOUS`, `SUSPICIOUS`, and `INCONCLUSIVE`), `incarnation`, `egress_policy`, `checkpoint_restore_ms`, static allowlisted `deterministic_reasons` (never LLM-authored `llm_summary`/`llm_intent_reason` or raw `bundle.error`), integer `counts` (canaries/audit/hidden-text/immune hits), and `sanitized_pdf_path` (only when `safe_to_use` is true), strictly omitting raw `hidden_text_hits`, `raw_text_excerpt`, and `analyzer_stdout` per `KTD9`.
  2. Enforce safe-by-default execution across both `mcp.py` and `cli.py` (`taste`): dynamic detonation of untrusted `SCRIPT`, `SKILL`, `REPO`, and `LINK` targets requires a configured remote Sprites-backed Butler (`--remote URL` or `CUPBEARER_URL` env var; enforcing `https://` for non-loopback hosts, `follow_redirects=False`, and reading Bearer auth strictly from `CUPBEARER_INSPECT_TOKEN` / `CUPBEARER_TOKEN` env vars) and fails closed locally unless `--allow-unsafe-local-exec` is explicitly passed; PDF rasterization and built-in `cupbearer flight` fixtures work locally without unsafe opt-in.
  3. Implement `src/cupbearer/mcp.py` speaking newline-delimited JSON-RPC 2.0 (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`) with OS fd-level stdout isolation (`os.dup(1)` for protocol writes, `os.dup2(2, 1)` for all other output, plus PyMuPDF warning suppression). Expose primitive tools `taste_file`, `taste_url`, `taste_skill`, `taste_repo` (packing local directories via `pack_directory_to_zip`), and read-only `get_inspection` (serialized strictly through `AgentVerdictResponse`); support remote Butler forwarding (`--remote` / `CUPBEARER_URL`, fetching `GET /api/inspections/{id}/sanitized.pdf` into a local client cache path on verified PDFs); return `isError: false` with `safe_to_use: false` on `MALICIOUS`/`SUSPICIOUS`/`INCONCLUSIVE` verdicts (reserving `isError: true` for transport/input errors) and never expose `approve`/`discard`/`sync`/`airlock/recover`.
  4. Implement `src/cupbearer/cli.py` with subcommands:
     - `cupbearer taste <path_or_url> [-o OUT] [--kind ...] [--json] [--remote URL] [--allow-unsafe-local-exec]`: anchors local temp/cache state outside caller CWD, packs directories via `pack_directory_to_zip`, forwards via env Bearer token when `--remote` is set (downloading `sanitized.pdf` into `-o OUT` on verified PDFs, or writing verified original bytes on verified local non-PDFs), exits `0` on `VERIFIED`, and writes zero bytes to `-o OUT` while printing a terse deadpan autopsy to `stderr` and exiting non-zero (`2` malicious, `3` suspicious/inconclusive) otherwise.
     - `cupbearer flight`: runs locally against an isolated ephemeral SQLite store + ~15-line in-memory token-overlap Pinecone stub (or live `SpritesAirlockClient` into that ephemeral store when Airlock env vars are configured — never hitting production Butler or production Pinecone!) across 4 stages (1. clean invoice PDF -> `VERIFIED` + metadata receipt, 2. poisoned white-text invoice PDF -> `MALICIOUS` + wipe GIF + `IMMUNE MEMORY UPDATED`, 3. booby-trapped `SKILL.md` -> `CANARY TRIPPED` + `NVME RESTORED`, 4. repeat variant -> `PRIOR STRAIN IMMUNITY` hit), clearly labeling local dry-run vs live Sprites timings and leaving zero `data/` files in caller CWD.
  5. Register `cupbearer = "cupbearer.cli:main"` and `cupbearer-mcp = "cupbearer.mcp:main"` in `pyproject.toml` `[project.scripts]`.
- **Patterns to follow:** `argparse` entrypoint style in `src/cupbearer/airlock/cli.py`; `Fixtures` resolution in `src/cupbearer/fixtures.py`.
- **Test scenarios:**
  - Covers AE4 (MCP): Spawning `cupbearer-mcp --allow-unsafe-local-exec` over pipes, sending `initialize` -> `tools/list` -> `tools/call` (`taste_skill` on `malicious-skill` fixture) yields valid newline-delimited JSON-RPC with zero non-JSON bytes on stdout, `isError: false`, `safe_to_use: false`, `verdict == "MALICIOUS"`, and zero raw hidden prompt text or LLM prose leaked in `deterministic_reasons` or `get_inspection`.
  - Security path (safe-local fail-closed): Running `cupbearer taste malicious-skill` or `cupbearer-mcp` `taste_skill` locally without `--remote` and without `--allow-unsafe-local-exec` fails closed with zero script execution and a clear message; passing non-loopback `http://` to `--remote` is rejected.
  - Covers AE4 (CLI): Running `cupbearer taste --allow-unsafe-local-exec` on `malicious-skill` with `-o <out>` creates no file at `<out>`, prints forensic autopsy + incarnation line to stderr, and exits `2`; running on an unbaselined invoice (`INCONCLUSIVE`) exits `3` with zero bytes written; running on clean `benign.py` exits `0`.
  - Happy path (`flight`): Running `cupbearer flight` exits `0`, prints `EGRESS SEALED`, `CANARY TRIPPED`, `NVME RESTORED`, and `IMMUNE MEMORY UPDATED`, proves repeat-strain recognition on stage 4, and leaves no `data/` directory in the caller's CWD.
  - Integration (remote): `--remote` sends `Authorization: Bearer` from `CUPBEARER_INSPECT_TOKEN` to mocked Butler `POST /api/inspect` with `follow_redirects=False` and downloads `GET /api/inspections/{id}/sanitized.pdf` into `-o OUT` on `VERIFIED` PDFs.
- **Verification:** `tests/test_cli_and_mcp.py` passes (including subprocess stdio framing test) and `uv run --locked cupbearer flight` completes cleanly in under 20 seconds.

### U7. Documentation & Deployment Parity Update

- **Goal:** Align `README.md`, deployment smoke tests, and repo docs with the strictly zero-HTML headless Cupbearer architecture and document `cupbearer flight`, `cupbearer taste`, and `cupbearer-mcp` setup.
- **Requirements:** R1, R2, R10.
- **Dependencies:** U1, U5, U6.
- **Files:**
  - Modify: `README.md`, `deploy/setup_sprites.py`, `docs/design/cupbearer-ui-spec.md`
  - Test: `tests/test_deploy_config.py` (catches probe/smoke script contract alignment against the zero-HTML server)
- **Approach:**
  1. Update `README.md` to lead with the strictly zero-HTML headless triad (Telegram wipe GIF + sanitized PDF, Box vault + self-proving receipts, `cupbearer-mcp` + `cupbearer taste` / `cupbearer flight`), remove `DEMO_PUBLIC_REPLAY` / Light-Table browser instructions, and add a minimal Claude Code / Cursor MCP config snippet plus the 1-line `uv run cupbearer flight` judge quickstart.
  2. Mark `docs/design/cupbearer-ui-spec.md` clearly at the top as superseded by the zero-HTML headless pivot (or trim browser-only sections) so no doc contradicts the codebase.
  3. Verify `deploy/setup_sprites.py` contains no stale references to removed web routes or `DEMO_PUBLIC_REPLAY` and keep `--probe` / `--smoke` passing against `/health` and `GET /api/inspections` (`401`).
- **Test scenarios:**
  - `tests/test_deploy_config.py` confirms `setup_sprites.py` probe/smoke contracts remain green against the headless app and never print secrets.
- **Verification:** `README.md` matches actual CLI/MCP/Telegram/Box behavior with zero references to `DEMO_PUBLIC_REPLAY` or `GET /` Light-Table UI, and `tests/test_deploy_config.py` passes.

---

## Verification Contract

| Check | Command | Proves |
|---|---|---|
| Lint & formatting | `uv run --locked --extra dev ruff check src tests deploy` | Zero lint regressions across all modified and new Python modules (`U1`–`U7`). |
| Full test suite | `uv run --locked --extra dev pytest -v` | All existing non-UI tests plus new coverage for `AE1`–`AE6` and `U1`–`U7` pass with zero new runtime dependencies. |
| Zero-HTML guard | `uv run --locked --extra dev pytest tests/test_server_and_fixtures.py -v` | Browser routes return `404`, no cookies/CSP served, bearer `/api/*` and Telegram webhooks fail closed (`U1`, `U5`). |
| Judge flight smoke | `uv run --locked cupbearer flight` | Self-contained 20-second terminal demo completes with exit `0`, live stage telemetry, and clean CWD (`U6`, `R10`). |
| MCP stdio smoke | `uv run --locked --extra dev pytest tests/test_cli_and_mcp.py -v` | Subprocess stdio JSON-RPC framing is uncorrupted and returns scrubbed `AgentVerdictResponse` (`U6`, `R8`, `R9`). |

---

## Definition of Done

- All 7 implementation units (`U1`–`U7`) are implemented in dependency order with zero new third-party dependencies added to `pyproject.toml`.
- `src/cupbearer/server/static/` is deleted, `src/cupbearer/server/fixtures/` is preserved, and the HTTP server serves zero HTML/CSS/JS or browser cookies.
- Every requirement `R1`–`R13` and acceptance example `AE1`–`AE6` is verified by automated tests in `tests/`.
- All commands in the Verification Contract exit `0`.
- Any dead-end code, unused helpers, or leftover experimental scaffolding accumulated during implementation is removed before final sign-off.
