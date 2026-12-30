# Cinderstar Harness (`v0.1.3` — Early Alpha)

**A local-first AI agent workspace written in Rust** for running open-weight LLMs (Dense & MoE) on your own hardware or remote Linux GPU pods via `llama.cpp`, with workspace-confined coding/research tools, GGUF auto-detection, live streaming, and an encrypted local SSH key vault.

- Repository: [Quietforge909/Cinderstar-harness](https://github.com/Quietforge909/Cinderstar-harness)
- License: [Apache-2.0](LICENSE)

> **Early Alpha Notice — Please Read Before Using**
> - **1 person + AI-assisted build:** Cinderstar Harness `v0.1.3` is an early public release. Expect rough edges, unoptimized paths, and active changes.
> - **Model & tool tuning:** The confined agent loop and tool schemas were primarily developed and tested with **Qwen 3.8 27B / Qwen3 / Muse 1.5** models on `llama.cpp`. Other open-weight GGUF models work via automatic header detection, though tool-calling reliability varies by model.
> - **Recommended Context (`64K+`):** Core tools start lean (**10 schemas upfront**, loading up to **42 tools on demand** via `catalog.search` / `catalog.load`), while **64K+ context (`65,536+`)** (`q8_0` or `q4_0` KV cache) still gives automatic compaction and multi-turn outputs comfortable headroom.
> - **Security boundary:** The local/pod agent tools enforce strict workspace confinement (blocking path traversal, symlink escapes, DOS device names, vault/key files, and loopback/private SSRF targets), **but this is not a full VM or OS container sandbox**. Review what directories you bind and use appropriate caution when letting a model run shell commands (`process.run` / `terminal.session`) on sensitive machines.
> - **Platform status:** Tested primarily on **Windows (AMD ROCm / NVIDIA CUDA)** and **Linux GPU pods (NVIDIA CUDA)**. Native Linux desktop usage is early; **Desktop Use** is disabled in `v0.1.3`, and **MCP** is not wired yet.

---

## Demo & Screenshots
[cinderstar-v0.1.1-demo-4x.webm](https://github.com/user-attachments/assets/376298a8-3988-48bd-a6c6-6ed481c547ef)

![Cinderstar Harness v0.1.1 live tool run with auto-compaction](docs/assets/v011-demo-final.png)
*Muse 1.5 30B INT4 on AMD RX 7900 XT running 14/14 confined tool calls, live prefix-preserving auto-compaction, 4/4 unit tests passing, and `git.commit`.*

![Hardware and KV cache controls](docs/assets/hardware-kv.png)
*GGUF auto-detection, ROCm/CUDA GPU selection, independent K/V cache quantization, and live reuse telemetry.*

---
Model used: https://huggingface.co/Ericpbt909/Muse-Glimmer-v1-Heretic-GGUF

---
## What You Can Do

- **Run end-to-end local coding loops:** Map a repo with tree-sitter (`project.map`), apply multi-file edits (`file.patch`), run tests or background jobs (`process.run` / `process.job`), and commit verified changes (`git.commit`) on local open-weight GGUF models.
- **Work past context limits automatically:** Long research and coding sessions auto-compact at 85% context (prefix-preserving, model-adjustable reserve) without deleting your UI chat history.
- **Tune Dense & MoE hardware visually:** Auto-detect GGUF architecture, offload MoE experts to CPU, quantize K/V caches independently, and monitor live KV-cache prefix reuse on AMD ROCm or NVIDIA CUDA.
- **Burst to remote Linux GPU pods in 1 click:** Connect to Vast, RunPod, Clore, or bare-metal Linux machines over SSH using an OS-encrypted local key vault, with automated `llama.cpp` provisioning.
- **Extend with drop-in skills:** Drop custom `./skills/<name>/SKILL.md` playbooks into the workspace for repeatable workflows.

---

## What Works in `v0.1.3`

### 1. Local Model Manager (`Hardware` tab)
- Drop `.gguf` models (plus optional `mmproj-*.gguf` vision projectors or draft models) into `./models/` and click **Scan models**.
- Pure-Rust GGUF v2/v3 header reader auto-detects **Dense vs. MoE** (`expert_count` / `expert_used_count`), layers, KV heads, native max context, quantization, and **per-model thinking capability** (`enable_thinking` vs. `reasoning_effort` vs. none) synced to the chat composer.
- **Windows AMD ROCm Auto-Setup:** Automatically injects `%HIP_PATH%\bin` / `C:\Program Files\AMD\ROCm\*\bin` onto `PATH` and maps discrete GPUs past integrated Ryzen GPUs via `llama-server --list-devices`.
- **Multi-GPU & KV Cache Controls:** Select 1 or multiple GPUs (`--tensor-split`, `--split-mode`), MoE CPU expert offload (`--n-cpu-moe`), independent K/V cache quantization (`f16`, `bf16`, `q8_0`, `q4_0`), KV checkpoints (`--ctx-checkpoints 4`), flash attention, parallel slots, batch/ubatch sizes, and live KV-cache reuse telemetry.

### 2. Public Pod Mode + Local Encrypted SSH Key Vault
- Connect directly to remote Linux GPU pods (bare-metal, Vast, Clore, RunPod, etc.) over SSH.
- Store SSH private keys in the local encrypted vault (Windows **DPAPI** / Linux **`XChaCha20Poly1305`**). Keys stay on your machine and are blocked from agent file/process tools.
- Built-in **Probe** + **1-Click Setup** ([setup/linux/setup-pod.sh](setup/linux/setup-pod.sh)) installs verified `ggml-org/llama.cpp` CUDA/CPU binaries (with source-build fallback) and connects over a local SSH tunnel.

### 3. Confined Agent Loop, Lazy Tool Catalog, Memory, Code Intelligence, Terminals & Browser
- **42-tool confined agent loop with lazy loading (up to `64` steps/turn):** Starts with **10 lean core tools** upfront (`file.read`, `file.list`, `file.search`, `file.write`, `file.patch`, `process.run`, `git.inspect`, `catalog.search`, `catalog.load`, `context.compact`) and loads **32 additional tools on demand** (or automatically on direct call) across `editing` (`file.edit`, `file.facts`, `project.map`, `git.commit`), `project` (`project.search`, `project.context`, `project.explore`, `project.navigate`, `project.instructions`), `terminal` (`terminal.session`), `jobs` (`process.job`), `web` (`web.fetch`, `web.search`), `browser` (`browser.session`), `memory` (`memory.personal`, `memory.knowledge`, `project.instruction`, `memory.quarantine`), `planning` (`goal.*`, `plan.*`, `checklist`, `problems`), `skills` (`skill`), and `catalog` (`catalog.explore`).
- **Structural Code Intelligence (`local-ai-project`):** Revision-bound SQLite code index stored outside the workspace (`project.search` hybrid RRF + proximity passages, `project.context` token-budgeted packs, `project.explore` graph novelty frontier, `project.navigate` definitions/callers/references across Rust/Python/C/C++/Verilog/VHDL, and `project.instructions` for hierarchical `AGENTS.md`/`CLAUDE.md` rules).
- **Persistent Interactive Terminals (`terminal.session`):** Real Windows ConPTY (`local-ai-isolation`) and Unix interactive shells confined to the workspace with incremental output offsets, resize, and clean teardown.
- **Headless Browser Automation (`browser.session`):** Optional Playwright Chromium automation (`start`, `navigate`, `observe`, `read_text`, `click`, `fill`, `press`, `scroll`, `screenshot`, `list`, `close`) with SSRF protection via `local-ai-research::UrlPolicy` and workspace-confined screenshots. Requires `pip install playwright && playwright install chromium`.
- **Persistent & Quarantined Memory (`persistent_memory` + `local-ai-memory`):**
  - **Shared owner/project SQLite library** stored privately outside your workspace and attached to the desktop UI (`/api/memory`, `/api/library`): `memory.personal` (cross-project preferences), `memory.knowledge` (requires observed-source provenance read in the same chat), and `project.instruction` (`core` / `project` rules + `AGENTS.md` / `PROJECT.md` resolution).
  - **Quarantined execution memory (`memory.quarantine`):** Backed by `local-ai-memory::MemoryStore` (`Candidate -> Recallable` gates + CAS integrity transitions). Unverified proposals and failed tool retries remain quarantined (`Candidate`) and cannot self-promote into recall.
- **Durable Goals & Tactical Plans:** Structured per-chat `goal.*` lifecycle (`create`, `status`, `update`, `pause`, `resume`, `finish`, `cancel`) and `plan.*` steps (`set`, `read`, `update`) persisted across turns and restarts.
- **Automatic Context Compaction (`15%` default reserve):** Triggers at `85%` of context used (model-adjustable `5%–50%` or on-demand via `context.compact`), summarizing older turns without touching your saved UI chat transcript.
- **Live Work Activity Tracking & Streaming:** Real-time assistant reply streaming, optional **Debug thinking** view, live **Work → Activity** tool badges, and atomic crash-safe chat history persistence (`bridge-chats/`).
- **Team Setup:** Configure multi-agent rosters and assignments in the desktop UI.

---

## Quick Start

### Option A — Windows Release Zip (1-Click Launcher)
1. Download `cinderstar-v0.1.3-windows-x64.zip` from [GitHub Releases](https://github.com/Quietforge909/Cinderstar-harness/releases) and extract it.
2. *(Optional, for local GPUs)* Run the runtime helper to install `llama-server.exe` for your GPU:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\setup\windows\setup-runtime.ps1
   ```
3. Double-click **`cinderstar.exe`** (or run `.\cinderstar.exe` from PowerShell). It starts the local server on `http://127.0.0.1:47321/` and opens your browser automatically.

### Option B — Build & Run From Source

**Prerequisites:** Rust toolchain (`1.97+` / Edition `2024`).

```powershell
# Windows (excludes Unix-only local-ai-cli):
cargo run --release -p local-ai-desktop --bin cinderstar
```

```bash
# Linux (install llama-server first if running models locally):
chmod +x ./setup/linux/setup-runtime.sh
./setup/linux/setup-runtime.sh --backend auto

cargo run --release -p local-ai-desktop --bin cinderstar
```

CLI options for `cinderstar`:
- `--port <PORT>` — Loopback HTTP port (default `47321`, falls back to an ephemeral port if busy)
- `--listen <ADDR:PORT>` — Explicit loopback bind address (e.g. `127.0.0.1:47321`)
- `--data-dir <PATH>` — Custom private state/workspace directory
- `--assets-root <PATH>` — Custom path to `apps/desktop`
- `--no-open` — Start the server without opening a browser tab

---

## Running Tests

```powershell
# Windows:
cargo check --workspace --exclude local-ai-cli
cargo test -p local-ai-desktop --bin cinderstar
cargo test -p local-ai-desktop --lib service::owner::
```

```bash
# Linux:
cargo check --workspace
```

---

## Roadmap (`v0.2.0`)

- **Phase 3 — Staged Safety, Credentials, Research, MCP & Verified Skills:** Shadow workspace edits (`draft.*`, `workspace.candidate.*`), opaque secret handles (`credential.*`, `credential.handle.*`), grounded research (`research.select`, `research.notes`), external MCP servers (`mcp-servers.json`), quarantined artifacts (`artifact.*`), receipt-verified skill evaluation (`cumulative_skill_evaluation`), and project-scoped agent messaging (`communication.send`).
- **Linux Packaging:** Native Linux release archives and runtime polish.

---

## Repository Layout

```text
apps/desktop/          # Web UI served locally by cinderstar / local-ai-desktop-backend
crates/                # Rust workspace crates (core, host, model, tools, desktop, etc.)
setup/windows/         # Windows CUDA / ROCm / Vulkan / CPU llama.cpp setup script
setup/linux/           # Linux local & remote GPU pod setup scripts (setup-pod.sh)
skills/skill-builder/  # Built-in skill authoring workflow
config/                # Prompt-cache profile configuration
support/tool-guides/   # Core research tool guidance
docs/assets/           # README screenshots
```

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for full terms.
