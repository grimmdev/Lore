<p align="center">
  <img src="assets/lore-icon-round.png" alt="Lore icon" width="112" />
</p>

# Lore

[![Version](https://img.shields.io/github/v/release/grimmdev/Lore?label=version&color=f59e0b)](https://github.com/grimmdev/Lore/releases)
[![CI](https://github.com/grimmdev/Lore/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/grimmdev/Lore/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Lore%20Pack-f59e0b?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/lore-pack)
[![Container](https://img.shields.io/badge/ghcr.io-lore%20%7C%20lore--mcp-2496ED?logo=docker&logoColor=white)](https://github.com/grimmdev/Lore/pkgs/container/lore)
[![Live Demo](https://img.shields.io/badge/demo-grimmdev.github.io%2FLore-10b981)](https://grimmdev.github.io/Lore/)
[![License](https://img.shields.io/github/license/grimmdev/Lore)](LICENSE)

> Ever wished your codebase, docs, and closed GitHub issues could answer support questions on their own without leaking private code?

**See the workflow in action:** [Live Interactive Demo](https://grimmdev.github.io/Lore/). Watch how Lore turns a repo from `lore pack` and `lore audit` straight into live Discord, API, and MCP answers in milliseconds, so repeated support questions stop eating up engineering time.

Most support bots either hallucinate, leak proprietary code, or need vector databases and GPU servers just to answer basic project questions.

**Lore** streamlines that entire support loop: compile your repositories, PDFs, OpenAPI specs, and GitHub discussions into a single compressed `.lore` pack, lock down private code with depth controls (`docs` to `deep`) and post-quantum encryption, then serve cited answers in ~4 ms via CLI, OpenAI API, MCP, or Discord/Slack. Every closed issue and doc page becomes a fast, self-serve answer.

## Why `.lore` packs?

- **Small and fast**: A ~3.3 MB codebase with 200+ files packs down to ~1.3 MB (or ~280 KB at `surface` depth) and answers queries in a few milliseconds.
- **Safe for private repos**: You pick how deep the pack goes. At `surface` depth, Lore strips out all function bodies and internal file paths, keeping only docs, UI labels, public routes, config keys, and error messages.
- **Drop-in loading**: Drop new `.lore` files into `resources/` while the server is running and they show up on `/v1/models` automatically. Pass `"model": "auto"` to search across everything in `resources/`, or pick a specific pack name.
- **Runs on a weak CPU**: Works without an LLM at all (`extractive` mode), or pairs with a small 2-thread CPU model (`Qwen2.5-1.5B` or `Qwen2.5-0.5B`) via `llama.cpp` to write short, cited answers.
- **Encrypted at rest**: If you're storing or shipping private packs, you can seal them with hybrid post-quantum + traditional encryption (`ML-KEM-768` + `X25519` + `XChaCha20-Poly1305`) or a passphrase (`Argon2id`). Lore decrypts them in memory only.

---

## Quick Start

### Build

Requires Rust (`cargo build --release`). No C/C++ build tools needed:

```sh
cargo build --release
```

Prebuilt binaries for Linux, Windows, and macOS (plus a container image on `ghcr.io`) are also built by GitHub Actions on tagged releases.

### Pack a repository

```sh
# Open-source repo (docs, UI, config, and production code)
lore pack ../my-project -o resources/my-project.lore

# Private repo (docs + public UI/routes/configs only, no code bodies or file paths)
lore pack ../private-app --depth surface -o resources/private-app.lore

# Check what actually ended up in the pack
lore audit resources/private-app.lore
```

You can also pack a remote Git URL or documentation site directly (no `git` install needed for GitHub HTTPS URLs) and pull in GitHub Issues, Releases, or Discussions:

```sh
# Pack directly from GitHub (also works with https://github.com/owner/repo or any git URL)
lore pack gh:BurntSushi/ripgrep -o resources/ripgrep.lore

# Include closed GitHub Issues, Releases notes, and answered Discussions (with GITHUB_TOKEN)
lore pack https://github.com/owner/repo --github-issues closed --github-releases --github-discussions

# Pack a static/HTML documentation website (via sitemap.xml or same-origin crawl)
lore pack https://docs.example.com --max-pages 40 -o resources/docs.lore

# Or pass local extra docs, PDFs, OpenAPI specs, or exported JSON
lore pack ../my-project --docs ./manual.pdf --docs ./openapi.json

# Or sync an entire multi-repo workspace from one manifest
lore sync examples/lore.workspace.toml
```

### Query from the CLI

```sh
lore list
lore inspect resources/my-project.lore
lore search "Where are BIOS files stored by default?"
lore ask "How many players can join a netplay room?"
```

### Run the API server

Without an LLM (instant extractive excerpts + citations):

```sh
lore serve --resources ./resources --mode extractive
```

With a local CPU model:

```sh
# Downloads Qwen2.5-1.5B-Instruct Q4_K_M (~1 GB). Use --preset tiny for 0.5B (~470 MB).
lore download-model --preset small
lore serve --resources ./resources --spawn-llama
```

Or with Docker Compose (runs `lore` alongside a 2-CPU `llama.cpp` container):

```sh
lore download-model --preset small
docker compose up --build -d
```

Point **llmanywhere** or your bot at `http://127.0.0.1:8080/v1`. Set `LORE_API_KEY` if you want Bearer token auth.

---

## Choosing a pack depth (`--depth`)

| Depth | Best for | What's inside | Default citations |
| :--- | :--- | :--- | :--- |
| `docs` | Closed-source apps with good docs | Markdown/text docs, OpenAPI specs, Q&A JSON | `logical` (`Docs > Overview`) |
| `surface` | Private repos running public bots | Docs, UI text/placeholders, public routes, `Clamp` limits, log/error messages, public config keys (no code bodies or file paths) | `logical` (`UI > Netplay`) |
| `contracts` | Closed-source SDKs or APIs | Everything in `surface` plus public types and function signatures (no function bodies) | `module` (`SaveClient :: Upload`) |
| `source` | Open-source projects *(default)* | Docs, UI, configs, and production source code (skips tests) | `exact` (`path:line` or GitHub link) |
| `deep` | Internal team/contributor bots | Everything in `source` plus test suites and CI workflows | `exact` (`path:line`) |

To customize exclusions, redactions, bot tone, or topics the bot should refuse, drop a `lore.toml` (see [examples/lore.toml](examples/lore.toml)) or `.loreignore` into your repo root. Secrets like `.env` files, private keys, API tokens, JWTs, and high-entropy string literals are scrubbed automatically during packing.

---

## Encrypting private packs

If you don't want `.lore` files sitting on disk in plaintext:

```sh
# Generate a hybrid ML-KEM-768 + X25519 keypair (creates bot.key and bot.key.pub)
lore keygen -o bot.key

# Encrypt the pack for that key
lore pack ../private-app --depth surface --encrypt-to bot.key.pub -o resources/private.lore

# Audit and serve in memory using the secret key
lore audit resources/private.lore --identity bot.key
lore serve --resources ./resources --identity bot.key
```

You can also encrypt with a passphrase (`--encrypt-passphrase`) and unlock with `--passphrase` or `LORE_PASSPHRASE`. Encrypted and unencrypted `.lore` files can sit in `resources/` together.

### Ways to run Lore

You can run the same `resources/` folder in whichever mode fits your workflow:

- **CLI**: `lore search "..."` or `lore ask "..."`
- **OpenAI HTTP API + Web Inspector (`/ui`)**: `lore serve --resources ./resources` (includes `/v1/chat/completions`, `/v1/models`, `/v1/gaps`, one-click `/v1/gaps/promote` FAQ promotion, and `/ui`)
- **MCP Server (Claude Desktop, Cursor, Antigravity, VS Code)**: `lore mcp --resources ./resources` (includes [server.json](server.json) for MCP registries, [examples/mcp.json](examples/mcp.json) client config, and [skills/lore-faq/SKILL.md](skills/lore-faq/SKILL.md) for agent skills)
- **Bot Mode**:
  - Discord Gateway bot: `lore bot --discord-token $DISCORD_BOT_TOKEN --resources ./resources`
  - Slack / Mattermost / generic HTTP webhook bot: `lore bot --bind 127.0.0.1 --port 8090`
- **Auto-Sync**: `lore serve --sync gh:owner/repo --sync-interval 3600` to refresh a remote repo pack on a schedule.

### Syncing multiple repos with `lore sync`

If you run one FAQ bot across several repos or doc sites, put them in a `lore.workspace.toml` file (see [examples/lore.workspace.toml](examples/lore.workspace.toml)) and pack everything into `resources/` in one command:

```toml
resources = "resources"

[[pack]]
source = "https://github.com/grimmdev/Lore"
name = "lore"
title = "Lore FAQ Agent"
depth = "source"
github_issues = "closed"
github_releases = true

[[pack]]
source = "../private-backend"
name = "backend-faq"
depth = "surface"
docs = ["./manual.pdf"]
```

```sh
lore sync examples/lore.workspace.toml
```

### Build `.lore` packs automatically with GitHub Actions

Any repository can compile and audit its `.lore` pack in CI using `uses: grimmdev/Lore@master` (defined in [action.yml](action.yml), with a full workflow template in [examples/github-action-pack.yml](examples/github-action-pack.yml)):

```yaml
- uses: actions/checkout@v4

- name: Compile & audit .lore pack
  id: lore
  uses: grimmdev/Lore@master
  with:
    source: .
    depth: source
    github-issues: closed
    github-releases: "true"

- uses: actions/upload-artifact@v4
  with:
    name: lore-pack
    path: ${{ steps.lore.outputs.pack-path }}
```

The action downloads the matching release binary (`lore-linux-x86_64`, `lore-windows-x86_64.exe`, or `lore-macos-arm64`) or builds from source automatically, attaches exact commit permalink citations (`--repo-url` and `--ref`), runs `lore audit`, and exposes `steps.<id>.outputs.pack-path`.

### Closing unanswered questions (`/ui` and `/v1/gaps/promote`)

When `lore serve` runs, any question the bot abstains on is tracked in `GET /v1/gaps` and shown in the Web Inspector at `http://127.0.0.1:8080/ui`.

1. Open `/ui` in your browser and look under **Query Metrics & Unanswered Gaps**.
2. Click **Promote** next to any unanswered question and type the verified answer.
3. Lore immediately saves it to `resources/.promoted-faqs.json` and answers that question right away on the next query without rebuilding the `.lore` pack.

You can also promote via HTTP:

```sh
curl -X POST http://127.0.0.1:8080/v1/gaps/promote \
  -H "Content-Type: application/json" \
  -d '{"pack":"my-project","question":"How do I reset the watchdog?","answer":"Hold RESET low for 3 seconds."}'
```

### Signing public packs (`ML-DSA-65 + Ed25519`)

```sh
lore keygen --sign -o publisher.signkey
lore sign resources/my-project.lore --key publisher.signkey
lore serve --resources ./resources --verify-key publisher.signkey.pub --require-signed
```

---

## Benchmarks and tests

See [BENCHMARKS.md](BENCHMARKS.md) for measured pack sizes, compression ratios, encryption overhead, and retrieval speeds across `ripgrep`, `flask`, `JellyEmu`, and `Lore`, plus scripts in [benchmarks/](benchmarks/) to test your own repo.

```sh
cargo test
lore eval --cases eval/cases.json --pack jellyemu
lore eval --cases eval/exploratory.json --pack jellyemu
```

On the 206-file JellyEmu repo (`--depth source`):
- Pack size: `1,296 KB` (`2.46x` compression over `3,262 KB` raw source) vs `15.22 MB` for the old SQLite FTS5 index.
- Exploratory benchmark (`eval/exploratory.json`): `12/12` at `4.89 ms` median latency.
- Regression benchmark (`eval/cases.json`): `19/21` with zero hardcoded FAQ rules (`21/21` with [examples/jellyemu.facts.json](examples/jellyemu.facts.json)) at `3.71 ms` median latency.
