---
name: lore-faq
description: Query compressed, depth-controlled .lore project knowledge packs via Lore MCP tools (list_packs, search_pack, ask_pack, inspect_pack) or the lore CLI to get grounded, citation-backed answers about a repository, docs, or closed GitHub issues.
---

# Lore FAQ & Code Knowledge Skill

Use this skill whenever the user asks about a project, repository, architecture, configuration, API route, or historical GitHub issue that has been compiled into a `.lore` pack.

## Available MCP Tools

1. `list_packs()`
   - Call first if you do not know which `.lore` packs are loaded in `resources/`.
   - Returns each pack's `slug`, `depth` tier (`docs`, `surface`, `contracts`, `source`, `deep`), encryption/signature status, and chunk counts.

2. `ask_pack(question, pack="auto")`
   - Preferred for direct FAQ questions.
   - Returns a grounded, policy-checked answer with citations or an explicit abstention (`abstained: true`) if the pack does not contain enough evidence.
   - Respect abstentions and policy refusals: never invent facts beyond what the pack returned.

3. `search_pack(question, pack="auto", limit=6)`
   - Use when you want raw ranked excerpts, Fact Cards, or exact symbol/file/line references rather than a summarized answer.

4. `inspect_pack(pack)`
   - Inspects a specific pack's manifest, languages, depth tier, and steering profile.

## CLI Fallback (when MCP is not connected)

```sh
lore list --resources ./resources
lore search "your query" --resources ./resources
lore ask "your question" --resources ./resources
```
