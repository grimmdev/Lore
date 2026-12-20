# Benchmarks and Size Expectations

Because `.lore` packs separate the **compressed knowledge index** from the **CPU language model** (which lives in `models/`), pack sizes stay small even for large repositories.

All measurements below were taken with `target/release/lore.exe` (`3.64 MB` Windows binary) on a local machine.

---

## 1. Size and Speed Across Popular Repositories

Each repository was packed across all five depth tiers (`docs`, `surface`, `contracts`, `source`, `deep`) and verified with `lore audit`.

### `BurntSushi/ripgrep` (Rust CLI)

| Depth | Files | Raw Input | `.lore` Size | Ratio | Fact / FAQ Cards | Pack Time | Audit Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `docs` | 23 | 317.6 KB | 193.5 KB | 1.64x | 71 | 325 ms | 26 ms |
| `surface` | 23 | 317.6 KB | 193.5 KB | 1.64x | 71 | 991 ms | 26 ms |
| `contracts` | 72 | 1,284.4 KB | 289.1 KB | 4.44x | 71 | 339 ms | 33 ms |
| `source` | 129 | 2,134.7 KB | 1,101.6 KB | 1.94x | 71 | 832 ms | 107 ms |
| `deep` | 153 | 2,398.3 KB | 1,226.4 KB | 1.96x | 71 | 1,088 ms | 120 ms |

### `pallets/flask` (Python Web Framework)

| Depth | Files | Raw Input | `.lore` Size | Ratio | Fact / FAQ Cards | Pack Time | Audit Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `docs` | 90 | 533.7 KB | 335.8 KB | 1.59x | 0 | 761 ms | 38 ms |
| `surface` | 112 | 569.5 KB | 340.3 KB | 1.67x | 2 | 606 ms | 38 ms |
| `contracts` | 118 | 578.4 KB | 351.0 KB | 1.65x | 2 | 299 ms | 38 ms |
| `source` | 153 | 921.8 KB | 549.8 KB | 1.68x | 2 | 414 ms | 56 ms |
| `deep` | 208 | 1,159.3 KB | 688.0 KB | 1.69x | 2 | 772 ms | 69 ms |

### `JellyEmu` (C# + React/TypeScript Full-Stack App)

| Depth | Files | Raw Input | `.lore` Size | Ratio | Fact / FAQ Cards | Pack Time | Audit Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `docs` | 4 | 34.9 KB | 37.8 KB | 0.92x | 0 | 1,503 ms | 14 ms |
| `surface` | 106 | 1,911.9 KB | 282.5 KB | 6.77x | 363 | 2,290 ms | 32 ms |
| `contracts` | 174 | 2,552.3 KB | 521.3 KB | 4.90x | 363 | 620 ms | 48 ms |
| `source` | 206 | 3,183.7 KB | 1,419.1 KB | 2.24x | 363 | 1,250 ms | 134 ms |
| `deep` | 244 | 3,464.0 KB | 1,564.9 KB | 2.21x | 363 | 1,645 ms | 146 ms |

### `Lore` (This Repository)

| Depth | Files | Raw Input | `.lore` Size | Ratio | Fact / FAQ Cards | Pack Time | Audit Time |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `docs` | 1 | 5.7 KB | 8.8 KB | 0.65x | 1 | 248 ms | 16 ms |
| `surface` | 5 | 136.0 KB | 10.0 KB | 13.61x | 4 | 58 ms | 12 ms |
| `contracts` | 19 | 293.6 KB | 44.9 KB | 6.54x | 4 | 67 ms | 13 ms |
| `source` | 21 | 294.3 KB | 202.0 KB | 1.46x | 4 | 165 ms | 28 ms |
| `deep` | 23 | 321.2 KB | 222.2 KB | 1.45x | 4 | 1,281 ms | 68 ms |

---

## 2. Comparison vs. Previous SQLite FTS5 Index

On the 244-file `JellyEmu` repository:
- Previous Python SQLite FTS5 database (`index.sqlite`): **`15,224 KB` (`15.22 MB`)**
- `lore` at `--depth source`: **`1,419 KB` (`1.39 MB`)** (~10.7x smaller)
- `lore` at `--depth surface` (proprietary-safe, no code bodies): **`282.5 KB`** (~53x smaller)

---

## 3. Hybrid Post-Quantum Encryption Overhead

Sealing a `.lore` pack with `--encrypt-to <pub>` (`ML-KEM-768` + `X25519` + `HKDF-SHA256` + `XChaCha20-Poly1305`) adds a fixed **`1,167 bytes` (~1.1 KB)** envelope header/tag overhead regardless of pack size:
- `ripgrep-surface.lore` plaintext: `198,174 bytes`
- `ripgrep-surface.lore` encrypted (`LENC`): `199,341 bytes` (+`1,167 bytes`)

---

## 4. Retrieval Accuracy & Query Latency

Evaluated on `JellyEmu` (`--depth source`, `extractive` mode):
- **`eval/cases.json`** (17 sourced questions, 4 abstentions): **`19 / 21`** (`90.5%`) with zero hardcoded FAQ rules (`21 / 21` with [examples/jellyemu.facts.json](examples/jellyemu.facts.json)), **`~4.9 ms`** median query latency.
- **`eval/exploratory.json`** (10 held-out questions, 2 abstentions): **`12 / 12`** (`100%`) with zero hardcoded FAQ rules, **`~5.7 ms`** median query latency (up from `8 / 12` in the Python SQLite baseline).

---

## 5. Run the Benchmarks Yourself

Scripts are included in [benchmarks/](benchmarks/):

```powershell
# Windows (benchmark current repo + clone and benchmark flask & ripgrep)
.\benchmarks\run_benchmarks.ps1 -RepoPath . -ClonePopular

# Or benchmark any local repository
.\benchmarks\run_benchmarks.ps1 -RepoPath ..\my-repo
```

```sh
# Linux / macOS
CLONE_POPULAR=1 ./benchmarks/run_benchmarks.sh .
```
