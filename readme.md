# ZL-LSI Code Search

Fast, single-file C++17 code & text search engine with sharded BM25 + 128-dim trigram indexing, an embedded Web UI, REST API, optional web crawler, and one-click **Open in VS Code**.

* **Zero runtime dependencies** — runs natively on Windows (no WSL, Docker, or Node.js required).

* **Sub-millisecond search** across large repositories using a persistent shard index.

* **Portable** — download `zllsiv2.exe` from Releases or compile from a single `.cpp` file on Windows, Linux, or macOS.

## Quick Start (Windows `.exe`)

1. Download **`zllsiv2.exe`** from the **Releases** page.

2. Open **PowerShell** in the same folder and run:

```
.\zllsiv2.exe "C:\path\to\your\project" -j 1 --workers 2 --web






```

3. Open **http://127.0.0.1:8080** in your browser.

4. Press `Ctrl+C` in PowerShell to stop the server.

### Optional: Double-Click Launcher (`start.bat`)

Save this as `start.bat` next to `zllsiv2.exe`:

```
@echo off
set /p DIR=Paste project folder path: 
start "" http://127.0.0.1:8080
zllsiv2.exe "%DIR%" -j 1 --workers 2 --web
pause






```

## Build from Source

**Windows (MinGW-W64):**

```
# Standalone portable .exe (HTTP + Web UI + local search)
g++ -std=c++17 -O2 -static -pthread zllsi_v11_ssl.cpp -lws2_32 -o zllsiv2.exe
.\zllsiv2.exe --self-test






```

**Linux / macOS (with OpenSSL for HTTPS crawling):**

```
g++ -std=c++17 -O3 -pthread zllsi_v11_ssl.cpp -lssl -lcrypto -o zllsi
./zllsi --self-test






```

**Linux / macOS (zero dependencies, HTTP only):**

```
g++ -std=c++17 -O3 -pthread -DZLLSI_USE_OPENSSL=0 zllsi_v11_ssl.cpp -o zllsi
./zllsi --self-test






```

## Web UI Features

* **Match Mode selector:**

  * `Exact Phrase` *(default)* — matches the exact sequence of words together and highlights the full phrase.

  * `All Words` — file must contain every word (any order).

  * `Any Word` — BM25 ranked search across any matching word.

* **Result Limit selector:** `All (∞)` *(default)*, `Top 25`, `50`, `100`, `250`, or `1000`.

* **Open in VS Code:** Click any file path or the **Open in VS Code** button to jump directly to the exact file and line (`vscode://file/<path>:<line>:1`).

* **Live Sync button:** Re-indexes added/modified/deleted files without restarting.

* **Language filter chips:** Click chips below the search bar to filter quickly.

* **Shortcut:** Press `/` to focus the search box.

## Search Syntax

Filters are case-insensitive and can be combined freely:

| Filter | Example | Description | 
| ----- | ----- | ----- | 
| Language | `lang:cpp` | Filter by language alias (`cpp`, `c`, `python`, `js`, `ts`, `rust`, `go`, `java`, `sql`, etc.) | 
| Extension | `ext:hpp,cpp` | Include only specific extensions | 
| Exclude extension | `-ext:md` | Exclude extensions | 
| Path | `path:src/` | Match files containing path substring | 
| Exclude path | `-path:vendor/` | Exclude matching paths | 
| Exclude term | `-deprecated` | Exclude files containing a term | 
| Exact phrase | `"init failed"` | Match exact contiguous text | 
| Regex | `regex:"return [0-9]+;"` | Verify matches with ECMAScript regex | 

## CLI Reference

### Core Options

| Option | Default | Description | 
| ----- | ----- | ----- | 
| `--index <dir>` | `zllsi.idx` | Directory storing the shard index | 
| `--shards N` | `64` | Number of shards (`1..4096`) | 
| `-j N` | auto | Indexing worker threads | 
| `--no-sync` | off | Skip directory scan and open existing index instantly | 
| `--low-ram` | off | Compact tokens, disable trigram vectors, reduce memory | 
| `--no-trigram` | off | Disable 128-dim trigram reranking & fuzzy fallback | 
| `--verify-hash` | off | Verify content hash when file mtime changes | 
| `--compact` | off | Force compaction of stale/deleted postings | 
| `--max-file-mb N` | `4` | Partial-index threshold per file in MB | 
| `--commit <sha>` | — | Store git commit/tag in index manifest | 
| `--self-test` | — | Run built-in self-test suite (49 checks) | 

### Query & Output Options

| Option | Default | Description | 
| ----- | ----- | ----- | 
| `-q, --query "text"` | — | Run one-shot search in terminal and exit | 
| `--top N` | `10` | Max results (`0` = unlimited) | 
| `--context N` | `0` | Lines of context around best match | 
| `--all` | off | Require all query terms (AND semantics) | 
| `--json` | off | Output results/stats in JSON | 
| `--stats` | off | Show index statistics and language breakdown | 
| `--metrics` | off | Export Prometheus metrics | 
| `--no-color` | off | Disable ANSI terminal colors | 

### Web UI & Server Options

| Option | Default | Description | 
| ----- | ----- | ----- | 
| `--web, --serve` | off | Start embedded Web UI & REST API | 
| `--bind <ip>` | `127.0.0.1` | Bind address (`0.0.0.0` for LAN access) | 
| `--port N` | `8080` | HTTP port (`1..65535`) | 
| `--workers N` | auto | Bounded HTTP worker threads (max 32 auto) | 
| `--api-key <secret>` | off | Require `Bearer` / `X-API-Key` (or env `ZLLSI_API_KEY`) | 
| `--access-log` | off | Print JSON-line HTTP access logs | 

### Web Crawler Options

| Option | Default | Description | 
| ----- | ----- | ----- | 
| `--crawl <url>` | — | Crawl & index starting URL (or pass URL as first argument) | 
| `--crawl-dir <dir>` | `<index>/crawled` | Directory for mirrored text pages | 
| `--max-pages N` | `100` | Maximum pages to fetch | 
| `--max-depth N` | `3` | Maximum BFS link depth | 
| `--crawl-threads N` | `4` | Concurrent fetcher threads | 
| `--delay-ms N` | `50` | Politeness delay per host (ms) | 
| `--allow-external` | off | Follow links to other domains | 
| `--ignore-robots` | off | Ignore `robots.txt` rules | 
| `--insecure` | off | Skip TLS cert verification (self-signed HTTPS only) | 

## REST API

| Method | Endpoint | Auth | Description | 
| ----- | ----- | ----- | ----- | 
| `GET` | `/` | No | Embedded Web UI | 
| `GET` | `/health` | No | Liveness check | 
| `GET` | `/ready` | No | Readiness check | 
| `GET` | `/metrics` | No | Prometheus metrics | 
| `GET` | `/v1/stats` | Optional | Index stats, RAM usage, root path, top languages | 
| `GET` | `/v1/search?q=...` | Optional | Search (`top`, `context`, `all`, `fuzzy`, `ext`, `path`) | 
| `POST` | `/v1/sync` | Optional | Re-sync and save index | 

When `--api-key` is set, pass `Authorization: Bearer <secret>` or `X-API-Key: <secret>`.

## Common Recipes

**Instant launch (skip re-scanning):**

```
.\zllsiv2.exe "C:\path\to\project" --no-sync -j 1 --workers 2 --web






```

**Change port:**

```
.\zllsiv2.exe "C:\path\to\project" --no-sync -j 1 --workers 2 --web --port 9000






```

**Share on the same Wi-Fi (with password):**

```
.\zllsiv2.exe "C:\path\to\project" --no-sync -j 1 --workers 2 --web --bind 0.0.0.0 --port 8080 --api-key my-secret






```

Run `ipconfig` on the host PC to get its **IPv4 Address** (e.g. `192.168.1.15`), allow port `8080` in Windows Firewall, and open `http://192.168.1.15:8080` on your phone or another laptop.

**One-shot CLI search:**

```
.\zllsiv2.exe "C:\path\to\project" --no-sync -q "exact phrase" --top 20






```

**Crawl a local HTTP site:**

```
.\zllsiv2.exe http://127.0.0.1:8000 --max-pages 50 --web






```

## Benchmarks

Measured on **`v11.0`** (`g++ 12.2 -O3`, 2-core, 7.8 GB RAM Linux VM) using a synthetic 5-language monorepo (**50,000 files**, **5.27 MB**, 25 services, 64 shards):

| Metric | Result | 
| ----- | ----- | 
| Cold index build | **5,273.4 ms** (9,481 files/s) | 
| Save index (cold) | **180.5 ms** | 
| Warm no-op sync | **162.0 ms** (308,632 files/s, Save: **0.0 ms**) | 
| Unique symbol search (`NEEDLE_UNIQUE_50K_BENCH_TOKEN`) | **507.2 µs** (1 exact hit) | 
| Common symbol search (`fetchWithRetry`, top 10) | **2.08 ms** | 
| Exact phrase search (`"timeout_ms = 250"`, top 10) | **79.4 ms** (disk verification) | 
| Terms / Postings | **268,363** / **1,159,982** | 
| Disk index size | **16.03 MB** | 
| RAM footprint (fresh load / cold) | **45.67 MB** / 52.85 MB | 

> Real-world numbers vary by CPU cores, disk speed, and average file size.

## Generated Index Files (`zllsi.idx`)

* **`info.json`** — human-readable summary (document count, terms, postings, RAM estimate, source folder path).

* **`manifest.zlm`** — binary manifest with shard count, format version, timestamp, and checksum.

* **`shard_0000.zls` – `shard_0063.zls`** — sharded inverted index and trigram vectors (auto-recovered per shard if corrupted).

Add `zllsi.idx/` to your project's `.gitignore` if you run it inside a git repo.

## Troubleshooting

* **`127.0.0.1:8080` doesn't open on another device:** `127.0.0.1` only refers to the local PC. Use `--bind 0.0.0.0` and connect via `http://<PC-IPv4>:8080`.

* **Port already in use:** Pick another port with `--port 9000`.

* **Browser feels slow on huge results:** Switch the Web UI result selector from `All (∞)` to `Top 100`.

* **HTTPS crawl fails on Windows:** Default Windows `.exe` builds disable OpenSSL (`OpenSSL=OFF`). Build on Linux/macOS with `-lssl -lcrypto` for HTTPS crawling.

* **Windows SmartScreen warning:** Normal for unsigned self-compiled `.exe` files. Click **More info → Run anyway**.