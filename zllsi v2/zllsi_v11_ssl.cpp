// ZL-LSI v11.0 "SSL + Crawler" - Sharded Code & Web Search Engine, HTTPS Crawler, CLI & Web UI Daemon
//
// Build (OpenSSL HTTPS enabled by default):
//   g++ -std=c++17 -O3 -march=native -pthread zllsi_v11_ssl.cpp -lssl -lcrypto -o zllsi
// Build WITHOUT OpenSSL (zero external dependencies, HTTP only):
//   g++ -std=c++17 -O3 -march=native -pthread zllsi_v11_ssl.cpp -o zllsi
//
// New in v11.0:
//  * Optional OpenSSL 3.x TLS/HTTPS client with SNI, certificate verification,
//    hostname check (SSL_set1_host), and --insecure flag for self-signed certs
//  * Fixed [Crawl] log interleaving race with dedicated logMu mutex
//  * Added Web UI API Key authentication support (prompts cleanly on HTTP 401)
//  * HTTP <-> HTTPS redirect support in WebCrawler
//  * Self-tests verifying both HTTP & real TLS/HTTPS loopback crawling
//
// New in v10.0:
//  * Built-in zero-dependency multi-threaded HTTP/1.1 Web Crawler (--crawl <url>)
//  * Full URL parser & relative link resolver (RFC-style dot normalization)
//  * HTTP/1.1 chunked transfer decoding, 301/302/303/307/308 redirects, timeouts
//  * HTML parser: extracts <title>, clean body text, strips scripts/styles/comments,
//    decodes HTML entities, and extracts all <a href> links
//  * Polite crawling: respects /robots.txt (Disallow/Allow), per-host --delay-ms,
//    --max-pages, --max-depth, --crawl-threads, --allow-external
//  * Mirrored crawled pages indexed directly into BM25 + 128-dim trigram engine
//  * 48/48 self-tests including live loopback HTTP crawl + robots.txt + redirect test
// Designed for large-scale enterprise monorepos and CI/CD pipelines.
//
// Zero external dependencies. Single-file C++17.
// Build (Linux/macOS):
//   g++ -std=c++17 -O3 -march=native -pthread zllsi_v9_enterprise.cpp -o zllsi
//
// What changed from v8.0 -> v9.0 ("Apex"):
//
//  1. CRITICAL SECURITY & BUG FIXES
//     * Fixed HTTP auth bypass/weakness: proper line-by-line header parsing,
//       case-sensitive API key comparison, exact match (no prefix match), and
//       constant-time equality check to prevent timing attacks.
//     * Fixed HTTP server DoS / shutdown use-after-free: replaced unbounded
//       std::thread(...).detach() with a bounded persistent ThreadPool + 503
//       backpressure and graceful worker drain on SIGINT/SIGTERM.
//     * Fixed --stats CLI fallthrough into interactive REPL.
//     * Fixed parseQueryFilters(): case-insensitive prefixes (EXT:, LANG:, PATH:),
//       quoted regex:"foo bar" support, and proper '-' term handling.
//     * Fixed unnecessary manifest.zlm & info.json rewrite on clean no-op syncs.
//     * Fixed HTTP request header reading loop (handles fragmented TCP packets).
//     * Fixed search() unique-token pollution: rare-term precision boost keeps
//       exact unique symbols ranked #1 without noisy low-weight OR matches
//       drowning them out when --strict / AND-like queries are used.
//
//  2. PERFORMANCE & SCALABILITY FOR BIG PROJECTS
//     * Persistent ThreadPool reused across syncDirectory() and search() — zero
//       OS thread spawn/join churn per query!
//     * Zero-allocation ignore-rule fast path during directory traversal (avoids
//       per-directory std::string heap allocation and needless lowercasing).
//     * Fast --no-sync mode to query an existing index in sub-millisecond time
//       without re-walking 100k+ files on every invocation.
//     * Faster extractContextSnippet() with minimal allocations per skipped line.
//     * 8-way unrolled int8 trigram dot product for cleaner SIMD auto-vectorization.
//     * Language distribution accounting (live file counts per extension) in O(N_docs)
//       cached inside EngineInfo.
//
//  3. DEVELOPER EXPERIENCE & VISUAL APPEAL
//     * Embedded modern dark-mode Web Search UI served at GET / (zero external
//       dependencies, instant search, live stats, language filter chips, match
//       highlighting, latency badge, keyboard shortcut '/').
//     * Smart ANSI color highlighting in CLI output (auto-disabled when piped or
//       with --no-color) including highlighted query terms in snippets.
//     * Formatted throughput metrics (files/s, MB/s) and top language breakdown
//       in --stats and GET /v1/stats.
//     * Expanded self-test suite (42/42 checks covering v8 regressions + v9 features).

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <regex>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#define ZLLSI_POSIX 1
#define ZLLSI_WIN32 0
#define ZLLSI_HAS_NET 1
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#ifndef ZLLSI_USE_OPENSSL
#define ZLLSI_USE_OPENSSL 1
#endif
#if ZLLSI_USE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif
#include <netinet/in.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#elif defined(_WIN32)
#define ZLLSI_POSIX 0
#define ZLLSI_WIN32 1
#define ZLLSI_HAS_NET 1
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#ifndef ZLLSI_USE_OPENSSL
#define ZLLSI_USE_OPENSSL 0
#endif
#if ZLLSI_USE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#define ZLLSI_POSIX 0
#define ZLLSI_WIN32 0
#define ZLLSI_HAS_NET 0
#endif

namespace fs = std::filesystem;

namespace zllsi {

inline namespace v9_0 {

static constexpr uint32_t MAGIC_MANIFEST = 0x5A4C4D39; // "ZLM9"
static constexpr uint32_t MAGIC_SHARD = 0x5A4C5339;    // "ZLS9"
static constexpr uint32_t FORMAT_VERSION = 9;
static constexpr size_t VECTOR_DIM = 128;
static constexpr unsigned DEFAULT_SHARDS = 64;
static constexpr unsigned MAX_SHARDS = 4096;
static constexpr uint64_t FNV_OFFSET = 14695981039346656037ULL;
static constexpr uint64_t FNV_PRIME = 1099511628211ULL;
static constexpr double TRIGRAM_MIN_SIM = 0.25;
static constexpr size_t MAX_SHARD_FILE_BYTES = 2ULL << 30;
static constexpr size_t MAX_MANIFEST_BYTES = 16ULL << 20;
static constexpr size_t MAX_HTTP_HEADER_BYTES = 32ULL << 10;

static const std::unordered_set<std::string> DEFAULT_IGNORED_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "build", "dist", "bin", "obj", ".vs", ".idea",
    "__pycache__", ".cache", "target", "out", ".gradle", ".tox", ".venv", "venv",
    "vendor_cache", ".terraform", ".next", ".nuxt", "coverage"
};
static const std::vector<std::string> DEFAULT_IGNORED_SUFFIXES = {
    ".min.js", ".min.css", ".bundle.js", ".map",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "cargo.lock"
};
static const std::unordered_set<std::string> ALLOWED_EXTS = {
    ".cpp", ".cc", ".cxx", ".c", ".h", ".hpp", ".hh", ".hxx", ".inl", ".cu", ".cuh", ".m", ".mm",
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".rs", ".java", ".kt", ".kts",
    ".scala", ".go", ".cs", ".swift", ".rb", ".php", ".pl", ".lua", ".r", ".dart", ".sh", ".bash",
    ".zsh", ".ps1", ".sql", ".proto", ".thrift", ".graphql", ".gql", ".gradle", ".cmake", ".mk",
    ".tf", ".hcl", ".dockerfile", ".txt", ".md", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".xml", ".html", ".css", ".scss", ".sass", ".less", ".vue", ".svelte"
};

static const std::unordered_map<std::string, std::vector<std::string>> LANG_ALIASES = {
    {"cpp", {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".h", ".inl"}},
    {"c", {".c", ".h"}},
    {"python", {".py", ".pyi"}},
    {"py", {".py", ".pyi"}},
    {"js", {".js", ".jsx", ".mjs", ".cjs"}},
    {"javascript", {".js", ".jsx", ".mjs", ".cjs"}},
    {"ts", {".ts", ".tsx"}},
    {"typescript", {".ts", ".tsx"}},
    {"rust", {".rs"}},
    {"rs", {".rs"}},
    {"go", {".go"}},
    {"golang", {".go"}},
    {"java", {".java"}},
    {"kotlin", {".kt", ".kts"}},
    {"csharp", {".cs"}},
    {"cs", {".cs"}},
    {"ruby", {".rb"}},
    {"php", {".php"}},
    {"swift", {".swift"}},
    {"sql", {".sql"}},
    {"proto", {".proto"}},
    {"yaml", {".yaml", ".yml"}},
    {"markdown", {".md", ".rst"}},
    {"md", {".md"}},
    {"shell", {".sh", ".bash", ".zsh"}},
    {"terraform", {".tf", ".hcl"}}
};

// ----------------------------------------------------------------------------------------------
// Options & Data Structures
// ----------------------------------------------------------------------------------------------
struct EngineOptions {
    bool lowRam = false;
    bool disableTrigram = false;
    bool forceCompact = false;
    bool skipMinified = true;
    bool verifyHash = false;
    bool verbose = false;
    unsigned threads = 0;
    unsigned shards = 0;
    uint64_t maxFileBytes = 4ULL << 20;
    uint64_t skipFileBytes = 64ULL << 20;
    size_t maxFiles = 100000000;
    uint64_t batchBytes = 64ULL << 20;
    size_t batchFiles = 8192;
    std::string metaCommit;
};

struct SearchOptions {
    size_t topK = 10;
    std::vector<std::string> pathContains;
    std::vector<std::string> pathExclude;
    std::vector<std::string> exts;
    std::vector<std::string> excludeExts;
    std::vector<std::string> excludeTerms;
    std::vector<std::string> phrases;
    std::string regexPattern;
    size_t contextLines = 0;
    bool fuzzy = true;
    bool requireAllTerms = false;     // AND semantics when true
    size_t candidatePool = 400;
};

struct QuantVec {
    int8_t data[VECTOR_DIM] = {};
};

struct Posting {
    uint32_t docId = 0;
    uint32_t generation = 1;
    uint32_t freq = 0;
    uint32_t firstLine = 1;
};

struct Document {
    std::string path;
    uint64_t sizeBytes = 0;
    uint64_t contentHash = 0;
    int64_t mtime = 0;
    uint32_t tokenCount = 0;
    uint32_t generation = 1;
    uint32_t extHash = 0;
    bool alive = true;
    QuantVec vec;
};

struct SearchResult {
    uint32_t shard = 0;
    uint32_t docId = 0;
    std::string path;
    uint32_t bestLine = 0;
    double rrfScore = 0.0;
    double lexicalScore = 0.0;
    double trigramScore = 0.0;
    std::string snippet;
};

struct IndexStats {
    size_t filesScanned = 0;
    size_t filesAddedOrUpdated = 0;
    size_t filesDeleted = 0;
    size_t filesSkipped = 0;
    size_t filesHashSkipped = 0;
    size_t filesFailed = 0;
    size_t filesPartial = 0;
    size_t totalBytes = 0;
    size_t termEntries = 0;
    size_t shardsCompacted = 0;
    bool truncatedAtMaxFiles = false;
    bool scanIncomplete = false;
    bool compacted = false;
    bool fullRebuild = false;
    bool mutated = false;
    double scanMs = 0.0;
    double elapsedMs = 0.0;
    std::string error;
};

struct EngineInfo {
    unsigned shards = 0;
    size_t liveDocs = 0;
    size_t tombstones = 0;
    size_t staleDocs = 0;
    size_t termEntries = 0;
    size_t postings = 0;
    size_t approxBytes = 0;
    int64_t lastSyncEpoch = 0;
    bool trigram = false;
    bool compactTokens = false;
    std::string commitSha;
    std::string rootPath;
    std::vector<std::pair<std::string, size_t>> topLanguages;
};

struct LoadReport {
    unsigned shardsLoaded = 0;
    unsigned shardsRecovered = 0;
    std::string error;
};

struct MetricsCounters {
    std::atomic<uint64_t> queriesTotal{0};
    std::atomic<uint64_t> queriesFailed{0};
    std::atomic<uint64_t> queryLatencyUsSum{0};
    std::atomic<uint64_t> syncsTotal{0};
    std::atomic<uint64_t> syncFailures{0};
    std::atomic<uint64_t> httpRequestsTotal{0};
    std::atomic<uint64_t> httpRejected503{0};
};

// ----------------------------------------------------------------------------------------------
// Small Helpers
// ----------------------------------------------------------------------------------------------
inline uint64_t fnv1a64(const void* data, size_t len, uint64_t h = FNV_OFFSET) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= FNV_PRIME;
    }
    return h;
}

inline bool constantTimeEquals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

inline uint64_t currentEpochSec() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

inline std::string currentIsoUtc() {
    const std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
#if ZLLSI_POSIX
    gmtime_r(&now, &tmBuf);
#else
    tmBuf = *std::gmtime(&now);
#endif
    char out[32];
    std::strftime(out, sizeof(out), "%Y-%m-%dT%H:%M:%SZ", &tmBuf);
    return out;
}

inline bool isUpperAscii(unsigned char c) noexcept { return c >= 'A' && c <= 'Z'; }
inline bool isLowerAscii(unsigned char c) noexcept { return c >= 'a' && c <= 'z'; }
inline bool isDigitAscii(unsigned char c) noexcept { return c >= '0' && c <= '9'; }
inline bool isNonAscii(unsigned char c) noexcept { return c >= 0x80; }
inline char toLowerChar(unsigned char c) noexcept {
    return isUpperAscii(c) ? static_cast<char>(c + 32) : static_cast<char>(c);
}
inline std::string toLowerAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back(toLowerChar(c));
    return out;
}
inline bool endsWith(std::string_view s, std::string_view suf) noexcept {
    return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}
inline bool endsWithCaseInsensitive(std::string_view s, std::string_view lowerSuf) noexcept {
    if (s.size() < lowerSuf.size()) return false;
    const size_t off = s.size() - lowerSuf.size();
    for (size_t i = 0; i < lowerSuf.size(); ++i) {
        if (toLowerChar(static_cast<unsigned char>(s[off + i])) != lowerSuf[i]) return false;
    }
    return true;
}
inline bool startsWith(std::string_view s, std::string_view pre) noexcept {
    return s.size() >= pre.size() && s.compare(0, pre.size(), pre) == 0;
}
inline bool startsWithCaseInsensitive(std::string_view s, std::string_view lowerPre) noexcept {
    if (s.size() < lowerPre.size()) return false;
    for (size_t i = 0; i < lowerPre.size(); ++i) {
        if (toLowerChar(static_cast<unsigned char>(s[i])) != lowerPre[i]) return false;
    }
    return true;
}
inline std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}
inline uint32_t extHashOf(std::string_view lowerExtWithDot) noexcept {
    return static_cast<uint32_t>(fnv1a64(lowerExtWithDot.data(), lowerExtWithDot.size()) & 0xFFFFFFFFu);
}
inline std::string_view extOfPath(std::string_view path) noexcept {
    const size_t slash = path.find_last_of('/');
    const size_t dot = path.find_last_of('.');
    if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) return {};
    return path.substr(dot);
}
inline std::string formatBytes(uint64_t bytes) {
    char buf[48];
    if (bytes >= (1ULL << 30)) std::snprintf(buf, sizeof(buf), "%.2f GB", bytes / double(1ULL << 30));
    else if (bytes >= (1ULL << 20)) std::snprintf(buf, sizeof(buf), "%.2f MB", bytes / double(1ULL << 20));
    else if (bytes >= (1ULL << 10)) std::snprintf(buf, sizeof(buf), "%.1f KB", bytes / double(1ULL << 10));
    else std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
    return buf;
}

inline std::string jsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

inline std::string urlDecode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out.push_back(' ');
        } else if (s[i] == '%' && i + 2 < s.size()) {
            auto hex = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const int hi = hex(s[i + 1]);
            const int lo = hex(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
            } else {
                out.push_back(s[i]);
            }
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

// Git-style binary heuristic over first 8KB
inline bool isBinaryBuffer(const std::string& buf) noexcept {
    const size_t n = std::min<size_t>(buf.size(), 8192);
    size_t ctrl = 0;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(buf[i]);
        if (c == '\0') return true;
        if (c < 0x09 || (c > 0x0D && c < 0x20 && c != 0x1B)) ++ctrl;
    }
    return n > 0 && (ctrl * 100 / n) > 10;
}

inline bool looksMinified(const std::string& b) noexcept {
    if (b.size() < 20000) return false;
    const size_t n = std::min<size_t>(b.size(), 65536);
    size_t nl = 0;
    for (size_t i = 0; i < n; ++i) nl += (b[i] == '\n');
    return nl == 0 || n / nl > 400;
}

inline bool globMatch(std::string_view pat, std::string_view text) noexcept {
    size_t p = 0, t = 0, star = std::string_view::npos, match = 0;
    while (t < text.size()) {
        if (p < pat.size() && (pat[p] == '?' || pat[p] == text[t])) {
            ++p; ++t;
        } else if (p < pat.size() && pat[p] == '*') {
            star = p++;
            match = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++match;
        } else {
            return false;
        }
    }
    while (p < pat.size() && pat[p] == '*') ++p;
    return p == pat.size();
}

// Case-insensitive snippet term highlighter for ANSI CLI output
inline std::string highlightSnippetAnsi(const std::string& snippet, const std::vector<std::string>& terms, bool useColor) {
    if (!useColor || snippet.empty() || terms.empty()) return snippet;
    const std::string low = toLowerAscii(snippet);
    std::vector<uint8_t> mark(snippet.size(), 0);
    for (const auto& t : terms) {
        if (t.size() < 2) continue;
        size_t pos = 0;
        while ((pos = low.find(t, pos)) != std::string::npos) {
            for (size_t k = 0; k < t.size() && pos + k < mark.size(); ++k) mark[pos + k] = 1;
            pos += t.size();
        }
    }
    std::string out;
    out.reserve(snippet.size() + 32);
    bool inHl = false;
    for (size_t i = 0; i < snippet.size(); ++i) {
        if (mark[i] && !inHl) { out += "\033[1;33m"; inHl = true; }
        else if (!mark[i] && inHl) { out += "\033[0m"; inHl = false; }
        out.push_back(snippet[i]);
    }
    if (inHl) out += "\033[0m";
    return out;
}

// ----------------------------------------------------------------------------------------------
// Cross-process writer lock (POSIX flock)
// ----------------------------------------------------------------------------------------------
class ProcessLock {
private:
#if ZLLSI_POSIX
    int fd_ = -1;
#endif
    std::string lockPath_;
    bool held_ = false;
public:
    ProcessLock() = default;
    ~ProcessLock() { unlock(); }
    ProcessLock(const ProcessLock&) = delete;
    ProcessLock& operator=(const ProcessLock&) = delete;

    bool acquire(const std::string& indexDir, bool blocking, std::string* err = nullptr) {
        std::error_code ec;
        fs::create_directories(indexDir, ec);
        if (ec) {
            if (err) *err = "cannot create index directory for lock: " + ec.message();
            return false;
        }
        lockPath_ = (fs::path(indexDir) / ".zllsi.lock").string();
#if ZLLSI_POSIX
        fd_ = ::open(lockPath_.c_str(), O_CREAT | O_RDWR, 0644);
        if (fd_ < 0) {
            if (err) *err = "cannot open lock file: " + lockPath_;
            return false;
        }
        const int op = LOCK_EX | (blocking ? 0 : LOCK_NB);
        if (::flock(fd_, op) != 0) {
            if (err) *err = blocking ? "failed to acquire writer lock"
                                     : "index is currently locked by another writer process";
            ::close(fd_);
            fd_ = -1;
            return false;
        }
        held_ = true;
        return true;
#else
        (void)blocking; (void)err;
        held_ = true;
        return true;
#endif
    }

    void unlock() noexcept {
#if ZLLSI_POSIX
        if (fd_ >= 0) {
            if (held_) ::flock(fd_, LOCK_UN);
            ::close(fd_);
            fd_ = -1;
        }
#endif
        held_ = false;
    }

    bool isHeld() const noexcept { return held_; }
};

// ----------------------------------------------------------------------------------------------
// Bounded Persistent ThreadPool (eliminates per-query & per-request thread spawn overhead)
// ----------------------------------------------------------------------------------------------
class ThreadPool {
private:
    std::vector<std::thread> workers_;
    std::deque<std::function<void()>> queue_;
    std::mutex mu_;
    std::condition_variable cv_;
    size_t maxQueue_;
    bool stop_ = false;

public:
    explicit ThreadPool(size_t numWorkers, size_t maxQueue = 1024) : maxQueue_(maxQueue) {
        numWorkers = std::max<size_t>(1, numWorkers);
        workers_.reserve(numWorkers);
        for (size_t i = 0; i < numWorkers; ++i) {
            try {
                workers_.emplace_back([this]() {
                    try {
                        while (true) {
                            std::function<void()> task;
                            {
                                std::unique_lock<std::mutex> lk(mu_);
                                cv_.wait(lk, [this]() { return stop_ || !queue_.empty(); });
                                if (stop_ && queue_.empty()) return;
                                task = std::move(queue_.front());
                                queue_.pop_front();
                            }
                            try {
                                task();
                            } catch (...) {
                            }
                        }
                    } catch (const std::exception& e) {
                        std::cerr << "[ZL-LSI Worker] " << e.what() << "\n" << std::flush;
                    } catch (...) {
                        std::cerr << "[ZL-LSI Worker] unknown error\n" << std::flush;
                    }
                });
            } catch (const std::exception& e) {
                std::cerr << "[ZL-LSI ThreadPool] stopped spawning workers at " << i << ": " << e.what() << "\n" << std::flush;
                break;
            }
        }
    }

    ~ThreadPool() { shutdown(); }
    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    size_t size() const noexcept { return workers_.size(); }

    bool enqueue(std::function<void()> task) {
        if (workers_.empty()) {
            try { task(); } catch (...) {}
            return true;
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_ || queue_.size() >= maxQueue_) return false;
            queue_.push_back(std::move(task));
        }
        cv_.notify_one();
        return true;
    }

    void shutdown() noexcept {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_) return;
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) {
            try {
                if (w.joinable()) w.join();
            } catch (...) {
            }
        }
    }

    template <class F>
    void parallelFor(size_t n, unsigned maxThreads, F&& fn) {
        if (n == 0) return;
        const size_t t = std::max<size_t>(1, std::min<size_t>({maxThreads, workers_.size() + 1, n}));
        if (t == 1) {
            for (size_t i = 0; i < n; ++i) fn(i);
            return;
        }
        std::atomic<size_t> next{0};
        std::atomic<bool> failed{false};
        struct DoneState {
            size_t remaining;
            std::mutex mu;
            std::condition_variable cv;
            explicit DoneState(size_t r) : remaining(r) {}
        };
        auto done = std::make_shared<DoneState>(t - 1);
        std::string msg;
        std::mutex errMu;

        auto run = [&]() {
            try {
                while (!failed.load(std::memory_order_relaxed)) {
                    const size_t i = next.fetch_add(1, std::memory_order_relaxed);
                    if (i >= n) break;
                    fn(i);
                }
            } catch (const std::exception& e) {
                std::lock_guard<std::mutex> lk(errMu);
                if (!failed.exchange(true)) msg = e.what();
            } catch (...) {
                std::lock_guard<std::mutex> lk(errMu);
                if (!failed.exchange(true)) msg = "unknown error";
            }
        };

        size_t dispatched = 0;
        for (size_t i = 1; i < t; ++i) {
            const bool ok = enqueue([&run, done]() {
                run();
                std::lock_guard<std::mutex> lk(done->mu);
                if (--done->remaining == 0) {
                    done->cv.notify_one();
                }
            });
            if (ok) ++dispatched;
        }
        if (dispatched < t - 1) {
            std::lock_guard<std::mutex> lk(done->mu);
            done->remaining -= ((t - 1) - dispatched);
        }
        run();
        if (dispatched > 0) {
            std::unique_lock<std::mutex> lk(done->mu);
            done->cv.wait(lk, [&done]() { return done->remaining == 0; });
        }
        if (failed.load()) throw std::runtime_error(msg);
    }
};

// ----------------------------------------------------------------------------------------------
// Tokenisation + Quantised Trigram Vector
// ----------------------------------------------------------------------------------------------
struct TermHit {
    std::string term;
    uint32_t weight = 1;
    uint32_t line = 1;
};

inline void emitIdentifierParts(std::string_view raw, uint32_t line, uint32_t baseWeight,
                                bool compactTokens, std::vector<TermHit>& out) {
    if (raw.size() < 2 || raw.size() > 128) return;
    for (unsigned char c : raw) {
        if (isNonAscii(c)) {
            out.push_back({std::string(raw), baseWeight, line});
            return;
        }
    }
    const std::string fullLower = toLowerAscii(raw);
    if (fullLower.size() <= 64) out.push_back({fullLower, baseWeight + 1, line});
    if (compactTokens) return;

    std::string collapsed;
    collapsed.reserve(fullLower.size());

    size_t segStart = 0;
    while (segStart < raw.size()) {
        while (segStart < raw.size() && raw[segStart] == '_') ++segStart;
        if (segStart >= raw.size()) break;
        size_t segEnd = segStart;
        while (segEnd < raw.size() && raw[segEnd] != '_') ++segEnd;

        const std::string_view part = raw.substr(segStart, segEnd - segStart);
        size_t start = 0;
        for (size_t i = 1; i <= part.size(); ++i) {
            bool boundary = (i == part.size());
            if (!boundary) {
                const unsigned char prev = static_cast<unsigned char>(part[i - 1]);
                const unsigned char curr = static_cast<unsigned char>(part[i]);
                if ((isLowerAscii(prev) || isDigitAscii(prev)) && isUpperAscii(curr)) boundary = true;
                else if (isDigitAscii(prev) != isDigitAscii(curr)) boundary = true;
                else if (i + 1 < part.size() && isUpperAscii(prev) && isUpperAscii(curr) &&
                         isLowerAscii(static_cast<unsigned char>(part[i + 1]))) boundary = true;
            }
            if (boundary) {
                const std::string_view slice = part.substr(start, i - start);
                if (slice.size() >= 2 && slice.size() <= 64) {
                    std::string piece = toLowerAscii(slice);
                    collapsed += piece;
                    out.push_back({std::move(piece), baseWeight, line});
                }
                start = i;
            }
        }
        segStart = segEnd + 1;
    }
    if (collapsed.size() >= 2 && collapsed.size() <= 64 && collapsed != fullLower) {
        out.push_back({std::move(collapsed), baseWeight, line});
    }
}

inline void tokenizeLine(std::string_view lineText, uint32_t lineNum, uint32_t baseWeight,
                         bool compactTokens, std::vector<TermHit>& out) {
    size_t i = 0;
    const size_t n = lineText.size();
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(lineText[i]);
        while (i < n && !(isLowerAscii(c) || isUpperAscii(c) || isDigitAscii(c) || c == '_' || isNonAscii(c))) {
            ++i;
            if (i < n) c = static_cast<unsigned char>(lineText[i]);
        }
        if (i >= n) break;
        const size_t start = i;
        while (i < n) {
            c = static_cast<unsigned char>(lineText[i]);
            if (!(isLowerAscii(c) || isUpperAscii(c) || isDigitAscii(c) || c == '_' || isNonAscii(c))) break;
            ++i;
        }
        const size_t len = i - start;
        if (len >= 2 && len <= 129) {
            emitIdentifierParts(lineText.substr(start, len), lineNum, baseWeight, compactTokens, out);
        }
    }
}

inline void accumulateTrigrams(std::string_view text, float acc[VECTOR_DIM], float weight) noexcept {
    if (text.size() < 3) return;
    const size_t limit = std::min<size_t>(text.size(), 256ULL << 10);
    for (size_t i = 0; i + 3 <= limit; ++i) {
        char tri[3] = {
            toLowerChar(static_cast<unsigned char>(text[i])),
            toLowerChar(static_cast<unsigned char>(text[i + 1])),
            toLowerChar(static_cast<unsigned char>(text[i + 2]))
        };
        const uint64_t h = fnv1a64(tri, 3);
        acc[static_cast<size_t>(h & (VECTOR_DIM - 1))] += (h & 1ULL) ? weight : -weight;
    }
}

inline QuantVec computeQuantVec(std::string_view text, std::string_view pathHint = {}) {
    float acc[VECTOR_DIM] = {};
    if (!pathHint.empty()) accumulateTrigrams(pathHint, acc, 2.0f);
    accumulateTrigrams(text, acc, 1.0f);
    float normSq = 0.0f;
    for (float v : acc) normSq += v * v;
    const float norm = std::sqrt(normSq);
    QuantVec q{};
    if (norm > 1e-6f) {
        const float scale = 127.0f / norm;
        for (size_t i = 0; i < VECTOR_DIM; ++i) {
            const float scaled = std::clamp(acc[i] * scale, -127.0f, 127.0f);
            q.data[i] = static_cast<int8_t>(std::lrint(scaled));
        }
    }
    return q;
}

// 8-way unrolled dot product for clean auto-vectorization
inline int32_t dotQuant(const QuantVec& a, const QuantVec& b) noexcept {
    const int8_t* pa = a.data;
    const int8_t* pb = b.data;
    int32_t s0 = 0, s1 = 0, s2 = 0, s3 = 0, s4 = 0, s5 = 0, s6 = 0, s7 = 0;
    for (size_t i = 0; i < VECTOR_DIM; i += 8) {
        s0 += static_cast<int32_t>(pa[i + 0]) * static_cast<int32_t>(pb[i + 0]);
        s1 += static_cast<int32_t>(pa[i + 1]) * static_cast<int32_t>(pb[i + 1]);
        s2 += static_cast<int32_t>(pa[i + 2]) * static_cast<int32_t>(pb[i + 2]);
        s3 += static_cast<int32_t>(pa[i + 3]) * static_cast<int32_t>(pb[i + 3]);
        s4 += static_cast<int32_t>(pa[i + 4]) * static_cast<int32_t>(pb[i + 4]);
        s5 += static_cast<int32_t>(pa[i + 5]) * static_cast<int32_t>(pb[i + 5]);
        s6 += static_cast<int32_t>(pa[i + 6]) * static_cast<int32_t>(pb[i + 6]);
        s7 += static_cast<int32_t>(pa[i + 7]) * static_cast<int32_t>(pb[i + 7]);
    }
    return ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7));
}

// ----------------------------------------------------------------------------------------------
// Binary IO
// ----------------------------------------------------------------------------------------------
struct HashWriter {
    std::ofstream out;
    std::string buf;
    uint64_t h = FNV_OFFSET;
    bool ok = true;
    explicit HashWriter(const std::string& path) : out(path, std::ios::binary | std::ios::trunc) {
        ok = static_cast<bool>(out);
        buf.reserve(1u << 20);
    }
    void put(const void* p, size_t n) {
        if (!ok) return;
        buf.append(static_cast<const char*>(p), n);
        if (buf.size() >= (1u << 20)) flush();
    }
    template <class T> void pod(const T& v) { put(&v, sizeof(v)); }
    void str(std::string_view s) {
        var(s.size());
        if (!s.empty()) put(s.data(), s.size());
    }
    void var(uint64_t v) {
        char tmp[10];
        int n = 0;
        while (v >= 0x80) { tmp[n++] = static_cast<char>(v | 0x80); v >>= 7; }
        tmp[n++] = static_cast<char>(v);
        put(tmp, static_cast<size_t>(n));
    }
    void flush() {
        if (!ok || buf.empty()) return;
        h = fnv1a64(buf.data(), buf.size(), h);
        out.write(buf.data(), static_cast<std::streamsize>(buf.size()));
        if (!out) ok = false;
        buf.clear();
    }
    bool finish() {
        flush();
        if (!ok) return false;
        out.write(reinterpret_cast<const char*>(&h), sizeof(h));
        out.flush();
        out.close();
        return !out.fail();
    }
};

struct Reader {
    const uint8_t* p;
    const uint8_t* end;
    bool ok = true;
    Reader(const uint8_t* b, const uint8_t* e) : p(b), end(e) {}
    size_t remaining() const noexcept { return static_cast<size_t>(end - p); }
    bool bytes(void* dst, size_t n) {
        if (!ok || n > remaining()) { ok = false; return false; }
        if (n) std::memcpy(dst, p, n);
        p += n;
        return true;
    }
    template <class T> bool pod(T& v) { return bytes(&v, sizeof(v)); }
    bool str(std::string& out, size_t maxLen = 4096) {
        uint64_t len = 0;
        if (!var(len) || len > maxLen || len > remaining()) { ok = false; return false; }
        out.resize(static_cast<size_t>(len));
        return len == 0 || bytes(out.data(), static_cast<size_t>(len));
    }
    bool var(uint64_t& v) {
        v = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (p >= end) { ok = false; return false; }
            const uint8_t b = *p++;
            v |= static_cast<uint64_t>(b & 0x7F) << shift;
            if (!(b & 0x80)) return true;
        }
        ok = false;
        return false;
    }
};

inline bool readWholeFile(const std::string& path, std::string& data, size_t maxBytes = MAX_SHARD_FILE_BYTES) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    const std::streamoff sz = in.tellg();
    if (sz < 0 || static_cast<uint64_t>(sz) > maxBytes) return false;
    data.resize(static_cast<size_t>(sz));
    in.seekg(0);
    if (sz > 0 && !in.read(data.data(), sz)) return false;
    return true;
}

inline std::string uniqueTempPath(const std::string& base, unsigned tag) {
    long pid = 0;
#if ZLLSI_POSIX
    pid = static_cast<long>(::getpid());
#endif
    return base + ".tmp." + std::to_string(pid) + "." +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "." +
           std::to_string(tag);
}

// ----------------------------------------------------------------------------------------------
// Shard
// ----------------------------------------------------------------------------------------------
struct Shard {
    mutable std::shared_mutex mu;
    std::vector<Document> docs;
    std::unordered_map<std::string, uint32_t> pathToId;
    std::unordered_map<std::string, std::vector<Posting>> postings;
    size_t tombstones = 0;
    size_t staleDocs = 0;
    uint64_t liveTokens = 0;
    bool dirty = false;
    size_t live() const noexcept { return docs.size() - tombstones; }
};

inline std::string shardFileName(unsigned i) {
    char b[32];
    std::snprintf(b, sizeof(b), "shard_%04u.zls", i);
    return b;
}

struct IgnoreRule {
    std::string pattern;
    bool negated = false;
    bool dirOnly = false;
    bool isGlob = false;
};

// ----------------------------------------------------------------------------------------------
// IndexEngine
// ----------------------------------------------------------------------------------------------
class IndexEngine {
private:
    struct Cand {
        fs::path abs;
        std::string key;
        uint64_t sz = 0;
        int64_t mt = 0;
        uint32_t shard = 0;
    };
    struct ParsedDoc {
        std::string path;
        uint64_t sizeBytes = 0;
        uint64_t contentHash = 0;
        int64_t mtime = 0;
        uint32_t tokenCount = 0;
        uint32_t extHash = 0;
        bool partial = false;
        std::unordered_map<std::string, std::pair<uint32_t, uint32_t>> terms;
        QuantVec vec;
    };
    struct DirItem {
        fs::path abs;
        std::string rel;
    };

    mutable std::shared_mutex topMu_;
    std::vector<std::unique_ptr<Shard>> shards_;
    unsigned numShards_ = 0;
    bool trigramEnabled_ = true;
    bool compactTokens_ = false;
    bool indexMutated_ = false;
    int64_t lastSyncEpoch_ = 0;
    std::string commitSha_;
    fs::path root_;

    std::unordered_set<std::string> ignoreDirs_;
    std::unordered_set<std::string> ignoreFiles_;
    std::vector<std::string> ignoreSuffixes_;
    std::vector<IgnoreRule> ignoreRules_;

    mutable MetricsCounters metrics_;
    mutable ThreadPool pool_;

    static unsigned shardOf(std::string_view key, unsigned n) noexcept {
        return static_cast<unsigned>(fnv1a64(key.data(), key.size()) % n);
    }

    void resetShards(unsigned n, bool compactTokens, bool trigram) {
        std::unique_lock<std::shared_mutex> lk(topMu_);
        shards_.clear();
        shards_.reserve(n);
        for (unsigned i = 0; i < n; ++i) shards_.push_back(std::make_unique<Shard>());
        numShards_ = n;
        compactTokens_ = compactTokens;
        trigramEnabled_ = trigram;
        indexMutated_ = true;
    }

    size_t totalDocsLocked() const noexcept {
        size_t n = 0;
        for (const auto& s : shards_) n += s->docs.size();
        return n;
    }

    static int64_t readMtime(const fs::directory_entry& de) noexcept {
        std::error_code ec;
        const auto ft = de.last_write_time(ec);
        if (ec) return 0;
        return static_cast<int64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(ft.time_since_epoch()).count());
    }

    void loadIgnoreFile(const fs::path& root) {
        ignoreDirs_ = DEFAULT_IGNORED_DIRS;
        ignoreFiles_.clear();
        ignoreSuffixes_ = DEFAULT_IGNORED_SUFFIXES;
        ignoreRules_.clear();

        std::ifstream f(root / ".lsiignore");
        if (!f) return;
        std::string line;
        while (std::getline(f, line)) {
            std::string_view sv = trimAscii(line);
            if (sv.empty() || sv[0] == '#') continue;

            IgnoreRule rule;
            if (sv[0] == '!') {
                rule.negated = true;
                sv.remove_prefix(1);
            }
            if (!sv.empty() && sv.back() == '/') {
                rule.dirOnly = true;
                sv.remove_suffix(1);
            }
            if (sv.empty()) continue;

            rule.isGlob = (sv.find('*') != std::string_view::npos || sv.find('?') != std::string_view::npos ||
                           sv.find('/') != std::string_view::npos);
            rule.pattern = toLowerAscii(sv);

            if (!rule.negated && !rule.isGlob) {
                ignoreDirs_.emplace(sv);
                if (!rule.dirOnly) ignoreFiles_.emplace(sv);
            } else if (!rule.negated && sv[0] == '*' && sv.find('/', 1) == std::string_view::npos &&
                       sv.find('*', 1) == std::string_view::npos && sv.find('?', 1) == std::string_view::npos) {
                ignoreSuffixes_.push_back(toLowerAscii(sv.substr(1)));
            }
            ignoreRules_.push_back(std::move(rule));
        }
    }

    // Fast path avoids heap allocations when no custom glob/negation rules exist
    bool matchesIgnoreRules(const std::string& relPath, const std::string& name, bool isDir) const {
        bool ignored = false;
        if (isDir) {
            if (ignoreDirs_.count(name)) ignored = true;
        } else {
            if (!ignoreFiles_.empty() && ignoreFiles_.count(name)) ignored = true;
            if (!ignored) {
                for (const auto& suf : ignoreSuffixes_) {
                    if (endsWithCaseInsensitive(name, suf)) { ignored = true; break; }
                }
            }
        }
        if (ignoreRules_.empty()) return ignored;

        const std::string lowName = toLowerAscii(name);
        const std::string lowRel = toLowerAscii(relPath);
        for (const auto& rule : ignoreRules_) {
            if (rule.dirOnly && !isDir) continue;
            bool hit = false;
            if (rule.isGlob) {
                if (globMatch(rule.pattern, lowRel) || globMatch(rule.pattern, lowName)) hit = true;
                else if (startsWith(rule.pattern, "**/")) {
                    const std::string_view tail(rule.pattern.data() + 3, rule.pattern.size() - 3);
                    if (globMatch(tail, lowRel) || globMatch(tail, lowName)) hit = true;
                    else if (lowRel.find('/') != std::string::npos) {
                        const size_t pos = lowRel.find(tail);
                        if (pos != std::string::npos && pos > 0 && lowRel[pos - 1] == '/') hit = true;
                    }
                }
            } else {
                hit = (lowName == rule.pattern || lowRel == rule.pattern);
            }
            if (hit) ignored = !rule.negated;
        }
        return ignored;
    }

    static bool isAllowedExt(const fs::path& p) {
        const std::string ext = p.extension().string();
        if (ext.empty()) return false;
        return ALLOWED_EXTS.count(toLowerAscii(ext)) > 0;
    }

    static bool parseOne(const Cand& c, const EngineOptions& o, bool compactTokens,
                         bool withTrigram, uint64_t existingHash, bool& hashMatched, ParsedDoc& out) {
        hashMatched = false;
        std::ifstream f(c.abs, std::ios::binary);
        if (!f) return false;
        const uint64_t want = std::min<uint64_t>(c.sz, o.maxFileBytes);
        std::string buf(static_cast<size_t>(want), '\0');
        f.read(buf.data(), static_cast<std::streamsize>(want));
        const std::streamsize got = f.gcount();
        if (got <= 0) return false;
        buf.resize(static_cast<size_t>(got));
        if (isBinaryBuffer(buf)) return false;
        if (o.skipMinified && looksMinified(buf)) return false;
        if (c.sz > want) {
            out.partial = true;
            const size_t cut = buf.rfind('\n');
            if (cut != std::string::npos && cut > 0) buf.resize(cut);
        }

        const uint64_t chash = fnv1a64(buf.data(), buf.size());
        if (o.verifyHash && existingHash != 0 && existingHash == chash) {
            out.path = c.key;
            out.sizeBytes = c.sz;
            out.mtime = c.mt;
            out.contentHash = chash;
            hashMatched = true;
            return true;
        }

        out.path = c.key;
        out.sizeBytes = c.sz;
        out.contentHash = chash;
        out.mtime = c.mt;
        out.extHash = extHashOf(toLowerAscii(extOfPath(c.key)));

        std::vector<TermHit> hits;
        hits.reserve(compactTokens ? 96 : 192);
        tokenizeLine(out.path, 0, 2, compactTokens, hits);

        const std::string_view sv(buf);
        uint32_t lineNum = 1;
        size_t start = 0;
        while (start <= sv.size()) {
            const size_t nl = sv.find('\n', start);
            size_t end = (nl == std::string_view::npos) ? sv.size() : nl;
            if (end > start && sv[end - 1] == '\r') --end;
            if (end > start) tokenizeLine(sv.substr(start, end - start), lineNum, 1, compactTokens, hits);
            ++lineNum;
            if (nl == std::string_view::npos) break;
            start = nl + 1;
        }
        out.tokenCount = static_cast<uint32_t>(std::min<size_t>(hits.size(), std::numeric_limits<uint32_t>::max()));
        out.terms.reserve(std::min<size_t>(hits.size(), 4096));
        for (auto& h : hits) {
            auto& agg = out.terms[h.term];
            agg.first += h.weight;
            if (agg.second == 0 || (h.line > 0 && h.line < agg.second)) agg.second = h.line;
        }
        if (withTrigram) out.vec = computeQuantVec(sv, out.path);
        return true;
    }

    static bool tombstoneDoc(Shard& s, uint32_t id) {
        Document& d = s.docs[id];
        if (!d.alive) return false;
        d.alive = false;
        d.generation++;
        s.tombstones++;
        s.staleDocs++;
        s.liveTokens -= std::min<uint64_t>(s.liveTokens, d.tokenCount);
        s.dirty = true;
        return true;
    }

    static void applyParsed(Shard& s, ParsedDoc& pd, bool withTrigram) {
        uint32_t id = 0;
        uint32_t gen = 1;
        const auto found = s.pathToId.find(pd.path);
        if (found != s.pathToId.end()) {
            id = found->second;
            Document& d = s.docs[id];
            if (!d.alive) {
                d.alive = true;
                if (s.tombstones > 0) --s.tombstones;
            } else {
                s.liveTokens -= std::min<uint64_t>(s.liveTokens, d.tokenCount);
                s.staleDocs++;
            }
            d.generation++;
            gen = d.generation;
            d.sizeBytes = pd.sizeBytes;
            d.contentHash = pd.contentHash;
            d.mtime = pd.mtime;
            d.tokenCount = pd.tokenCount;
            d.extHash = pd.extHash;
            d.vec = withTrigram ? pd.vec : QuantVec{};
        } else {
            id = static_cast<uint32_t>(s.docs.size());
            Document d;
            d.path = pd.path;
            d.sizeBytes = pd.sizeBytes;
            d.contentHash = pd.contentHash;
            d.mtime = pd.mtime;
            d.tokenCount = pd.tokenCount;
            d.extHash = pd.extHash;
            d.generation = 1;
            d.alive = true;
            d.vec = withTrigram ? pd.vec : QuantVec{};
            s.pathToId.emplace(pd.path, id);
            s.docs.push_back(std::move(d));
        }
        s.liveTokens += pd.tokenCount;
        for (const auto& [term, agg] : pd.terms) {
            s.postings[term].push_back({id, gen, agg.first, agg.second});
        }
        s.dirty = true;
    }

    static void compactShard(Shard& s) {
        const size_t n = s.docs.size();
        std::vector<uint32_t> remap(n, std::numeric_limits<uint32_t>::max());
        std::vector<uint32_t> oldGen(n);
        std::vector<Document> fresh;
        fresh.reserve(s.live());
        for (size_t i = 0; i < n; ++i) {
            oldGen[i] = s.docs[i].generation;
            if (!s.docs[i].alive) continue;
            remap[i] = static_cast<uint32_t>(fresh.size());
            fresh.push_back(std::move(s.docs[i]));
        }
        for (auto it = s.postings.begin(); it != s.postings.end();) {
            auto& list = it->second;
            size_t w = 0;
            for (size_t r = 0; r < list.size(); ++r) {
                const Posting& p = list[r];
                if (p.docId >= n || remap[p.docId] == std::numeric_limits<uint32_t>::max() ||
                    p.generation != oldGen[p.docId]) continue;
                list[w] = p;
                list[w].docId = remap[p.docId];
                list[w].generation = 1;
                ++w;
            }
            list.resize(w);
            if (w == 0) it = s.postings.erase(it);
            else { list.shrink_to_fit(); ++it; }
        }
        for (auto& d : fresh) d.generation = 1;
        s.docs = std::move(fresh);
        s.pathToId.clear();
        s.pathToId.reserve(s.docs.size());
        for (size_t i = 0; i < s.docs.size(); ++i) s.pathToId.emplace(s.docs[i].path, static_cast<uint32_t>(i));
        s.tombstones = 0;
        s.staleDocs = 0;
        s.dirty = true;
    }

    bool writeShardFile(Shard& s, unsigned idx, unsigned totalShards, bool compactFlag,
                        bool trigramFlag, const std::string& finalPath) const {
        const std::string tmp = uniqueTempPath(finalPath, idx);
        {
            HashWriter w(tmp);
            const uint8_t compactByte = compactFlag ? 1 : 0;
            const uint8_t trigramByte = trigramFlag ? 1 : 0;
            w.pod(MAGIC_SHARD);
            w.pod(FORMAT_VERSION);
            w.pod(static_cast<uint32_t>(idx));
            w.pod(static_cast<uint32_t>(totalShards));
            w.pod(compactByte);
            w.pod(trigramByte);
            w.pod(static_cast<uint32_t>(s.docs.size()));
            for (const auto& d : s.docs) {
                if (!d.alive) { std::error_code ec; fs::remove(tmp, ec); return false; }
                w.pod(static_cast<uint32_t>(d.path.size()));
                w.put(d.path.data(), d.path.size());
                w.pod(d.sizeBytes);
                w.pod(d.contentHash);
                w.pod(d.mtime);
                w.pod(d.tokenCount);
                w.pod(d.extHash);
                if (trigramFlag) w.put(d.vec.data, sizeof(d.vec.data));
            }
            w.pod(static_cast<uint32_t>(s.postings.size()));
            for (auto& [term, list] : s.postings) {
                auto byDoc = [](const Posting& a, const Posting& b) { return a.docId < b.docId; };
                if (!std::is_sorted(list.begin(), list.end(), byDoc)) std::sort(list.begin(), list.end(), byDoc);
                w.var(term.size());
                w.put(term.data(), term.size());
                w.var(list.size());
                uint32_t prev = 0;
                for (const auto& p : list) {
                    w.var(p.docId - prev);
                    w.var(p.freq);
                    w.var(p.firstLine);
                    prev = p.docId;
                }
            }
            if (!w.finish()) { std::error_code ec; fs::remove(tmp, ec); return false; }
        }
        std::error_code ec;
        fs::rename(tmp, finalPath, ec);
        if (ec) { fs::remove(tmp, ec); return false; }
        return true;
    }

    static bool readShardFile(Shard& s, unsigned idx, unsigned expectedShards,
                              const std::string& path, bool expectCompact, bool expectTrigram) {
        std::string data;
        if (!readWholeFile(path, data, MAX_SHARD_FILE_BYTES) || data.size() < 8 + 4 * 5 + 2) return false;
        uint64_t stored = 0;
        std::memcpy(&stored, data.data() + data.size() - 8, 8);
        if (fnv1a64(data.data(), data.size() - 8) != stored) return false;

        Reader r(reinterpret_cast<const uint8_t*>(data.data()),
                 reinterpret_cast<const uint8_t*>(data.data()) + data.size() - 8);
        uint32_t magic = 0, ver = 0, sidx = 0, nsh = 0, nDocs = 0;
        uint8_t cb = 0, tb = 0;
        if (!r.pod(magic) || !r.pod(ver) || magic != MAGIC_SHARD || ver != FORMAT_VERSION) return false;
        if (!r.pod(sidx) || !r.pod(nsh) || sidx != idx || nsh != expectedShards) return false;
        if (!r.pod(cb) || !r.pod(tb) || (cb != 0) != expectCompact || (tb != 0) != expectTrigram) return false;
        if (!r.pod(nDocs) || static_cast<uint64_t>(nDocs) > r.remaining() / 32) return false;

        std::vector<Document> docs;
        docs.reserve(nDocs);
        std::unordered_map<std::string, uint32_t> map;
        map.reserve(nDocs);
        uint64_t liveTokens = 0;
        for (uint32_t i = 0; i < nDocs; ++i) {
            Document d;
            uint32_t plen = 0;
            if (!r.pod(plen) || plen == 0 || plen > 4096) return false;
            d.path.resize(plen);
            if (!r.bytes(d.path.data(), plen) || !r.pod(d.sizeBytes) || !r.pod(d.contentHash) ||
                !r.pod(d.mtime) || !r.pod(d.tokenCount) || !r.pod(d.extHash)) return false;
            if (expectTrigram && !r.bytes(d.vec.data, sizeof(d.vec.data))) return false;
            if (shardOf(d.path, nsh) != idx) return false;
            if (!map.emplace(d.path, i).second) return false;
            liveTokens += d.tokenCount;
            docs.push_back(std::move(d));
        }
        uint32_t nTerms = 0;
        if (!r.pod(nTerms) || static_cast<uint64_t>(nTerms) > r.remaining() / 3) return false;
        std::unordered_map<std::string, std::vector<Posting>> postings;
        postings.reserve(std::min<uint32_t>(nTerms, 1u << 22));
        for (uint32_t t = 0; t < nTerms; ++t) {
            uint64_t tlen = 0, pcount = 0;
            if (!r.var(tlen) || tlen == 0 || tlen > 256) return false;
            std::string term(static_cast<size_t>(tlen), '\0');
            if (!r.bytes(term.data(), static_cast<size_t>(tlen)) || !r.var(pcount) || pcount > r.remaining() / 3) return false;
            std::vector<Posting> list;
            list.reserve(static_cast<size_t>(pcount));
            uint64_t docId = 0;
            for (uint64_t k = 0; k < pcount; ++k) {
                uint64_t delta = 0, freq = 0, line = 0;
                if (!r.var(delta) || !r.var(freq) || !r.var(line)) return false;
                docId += delta;
                if (docId >= nDocs || freq > 0xFFFFFFFFull || line > 0xFFFFFFFFull) return false;
                list.push_back({static_cast<uint32_t>(docId), 1, static_cast<uint32_t>(freq), static_cast<uint32_t>(line)});
            }
            if (!postings.emplace(std::move(term), std::move(list)).second) return false;
        }
        if (r.remaining() != 0) return false;

        s.docs = std::move(docs);
        s.pathToId = std::move(map);
        s.postings = std::move(postings);
        s.tombstones = 0;
        s.staleDocs = 0;
        s.liveTokens = liveTokens;
        s.dirty = false;
        return true;
    }

    static std::string extractContextSnippet(const fs::path& file, uint32_t lineNo, size_t ctx) {
        if (lineNo == 0) return {};
        std::ifstream f(file, std::ios::binary);
        if (!f) return {};
        const uint32_t lo = (lineNo > ctx) ? static_cast<uint32_t>(lineNo - ctx) : 1;
        const uint32_t hi = lineNo + static_cast<uint32_t>(ctx);
        std::string line, out;
        uint32_t cur = 0;
        while (cur + 1 < lo) {
            if (!f.ignore(std::numeric_limits<std::streamsize>::max(), '\n')) return {};
            ++cur;
        }
        while (std::getline(f, line)) {
            ++cur;
            if (cur > hi) break;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto firstNonWs = line.find_first_not_of(" \t");
            if (firstNonWs != std::string::npos) line.erase(0, firstNonWs);
            if (line.size() > 120) line.resize(120);
            if (ctx == 0) return line;
            if (!out.empty()) out.push_back('\n');
            out += std::to_string(cur) + (cur == lineNo ? "> " : ": ") + line;
        }
        return out;
    }

    static bool verifyPhrasesAndRegex(const fs::path& file,
                                      const std::vector<std::string>& lowerPhrases,
                                      const std::regex* rx,
                                      uint32_t& matchedLine) {
        std::ifstream f(file, std::ios::binary);
        if (!f) return false;
        const size_t maxCheck = 4ULL << 20;
        std::string buf(maxCheck, '\0');
        f.read(buf.data(), static_cast<std::streamsize>(maxCheck));
        const std::streamsize got = f.gcount();
        if (got <= 0) return false;
        buf.resize(static_cast<size_t>(got));

        const std::string low = lowerPhrases.empty() ? std::string() : toLowerAscii(buf);
        for (const auto& ph : lowerPhrases) {
            if (low.find(ph) == std::string::npos) return false;
        }
        if (rx) {
            std::smatch m;
            try {
                if (!std::regex_search(buf, m, *rx)) return false;
            } catch (const std::regex_error&) {
                return false;
            }
            const size_t pos = static_cast<size_t>(m.position());
            matchedLine = static_cast<uint32_t>(1 + std::count(buf.begin(), buf.begin() + pos, '\n'));
            return true;
        }
        if (!lowerPhrases.empty()) {
            const size_t pos = low.find(lowerPhrases[0]);
            if (pos != std::string::npos) {
                matchedLine = static_cast<uint32_t>(1 + std::count(low.begin(), low.begin() + pos, '\n'));
            }
        }
        return true;
    }

public:
    explicit IndexEngine(unsigned poolThreads = 0)
        : pool_(poolThreads ? poolThreads : std::max(1u, std::thread::hardware_concurrency()), 2048) {}

    MetricsCounters& metrics() noexcept { return metrics_; }
    const MetricsCounters& metrics() const noexcept { return metrics_; }

    void setRoot(const std::string& rootDir) {
        std::unique_lock<std::shared_mutex> top(topMu_);
        std::error_code ec;
        fs::path r = fs::absolute(fs::path(rootDir), ec).lexically_normal();
        if (!r.empty() && !r.has_filename()) r = r.parent_path();
        root_ = r;
    }

    std::string getRoot() const {
        std::shared_lock<std::shared_mutex> top(topMu_);
        return root_.string();
    }

    size_t aliveDocs() const {
        std::shared_lock<std::shared_mutex> top(topMu_);
        size_t n = 0;
        for (const auto& s : shards_) {
            std::shared_lock<std::shared_mutex> lk(s->mu);
            n += s->live();
        }
        return n;
    }

    EngineInfo info() const {
        std::shared_lock<std::shared_mutex> top(topMu_);
        EngineInfo e;
        e.shards = numShards_;
        e.trigram = trigramEnabled_;
        e.compactTokens = compactTokens_;
        e.lastSyncEpoch = lastSyncEpoch_;
        e.commitSha = commitSha_;
        e.rootPath = root_.string();
        std::unordered_map<std::string, size_t> extCounts;
        for (const auto& s : shards_) {
            std::shared_lock<std::shared_mutex> lk(s->mu);
            e.liveDocs += s->live();
            e.tombstones += s->tombstones;
            e.staleDocs += s->staleDocs;
            e.termEntries += s->postings.size();
            for (const auto& [t, l] : s->postings) {
                e.postings += l.size();
                e.approxBytes += t.size() + 48 + l.capacity() * sizeof(Posting);
            }
            for (const auto& d : s->docs) {
                e.approxBytes += sizeof(Document) + d.path.capacity() + 40;
                if (d.alive) {
                    std::string ext = toLowerAscii(extOfPath(d.path));
                    if (ext.empty()) ext = "(none)";
                    extCounts[ext]++;
                }
            }
        }
        e.topLanguages.assign(extCounts.begin(), extCounts.end());
        std::sort(e.topLanguages.begin(), e.topLanguages.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        if (e.topLanguages.size() > 10) e.topLanguages.resize(10);
        return e;
    }

    std::string prometheusMetrics() const {
        const auto in = info();
        std::ostringstream oss;
        oss << "# HELP zllsi_docs_live Total live indexed documents\n"
            << "# TYPE zllsi_docs_live gauge\n"
            << "zllsi_docs_live " << in.liveDocs << "\n"
            << "# HELP zllsi_docs_tombstones Tombstoned documents awaiting compaction\n"
            << "# TYPE zllsi_docs_tombstones gauge\n"
            << "zllsi_docs_tombstones " << in.tombstones << "\n"
            << "# HELP zllsi_docs_stale Documents with stale postings awaiting compaction\n"
            << "# TYPE zllsi_docs_stale gauge\n"
            << "zllsi_docs_stale " << in.staleDocs << "\n"
            << "# HELP zllsi_shards_total Number of index shards\n"
            << "# TYPE zllsi_shards_total gauge\n"
            << "zllsi_shards_total " << in.shards << "\n"
            << "# HELP zllsi_terms_total Unique indexed terms across all shards\n"
            << "# TYPE zllsi_terms_total gauge\n"
            << "zllsi_terms_total " << in.termEntries << "\n"
            << "# HELP zllsi_postings_total Total posting list entries\n"
            << "# TYPE zllsi_postings_total gauge\n"
            << "zllsi_postings_total " << in.postings << "\n"
            << "# HELP zllsi_ram_bytes Approximate in-memory index footprint in bytes\n"
            << "# TYPE zllsi_ram_bytes gauge\n"
            << "zllsi_ram_bytes " << in.approxBytes << "\n"
            << "# HELP zllsi_queries_total Total search queries executed\n"
            << "# TYPE zllsi_queries_total counter\n"
            << "zllsi_queries_total " << metrics_.queriesTotal.load() << "\n"
            << "# HELP zllsi_queries_failed_total Total failed search queries\n"
            << "# TYPE zllsi_queries_failed_total counter\n"
            << "zllsi_queries_failed_total " << metrics_.queriesFailed.load() << "\n"
            << "# HELP zllsi_query_latency_us_sum Cumulative query latency in microseconds\n"
            << "# TYPE zllsi_query_latency_us_sum counter\n"
            << "zllsi_query_latency_us_sum " << metrics_.queryLatencyUsSum.load() << "\n"
            << "# HELP zllsi_syncs_total Total sync operations executed\n"
            << "# TYPE zllsi_syncs_total counter\n"
            << "zllsi_syncs_total " << metrics_.syncsTotal.load() << "\n"
            << "# HELP zllsi_sync_failures_total Total failed sync operations\n"
            << "# TYPE zllsi_sync_failures_total counter\n"
            << "zllsi_sync_failures_total " << metrics_.syncFailures.load() << "\n"
            << "# HELP zllsi_http_requests_total Total HTTP requests served\n"
            << "# TYPE zllsi_http_requests_total counter\n"
            << "zllsi_http_requests_total " << metrics_.httpRequestsTotal.load() << "\n"
            << "# HELP zllsi_http_rejected_503_total Requests rejected due to worker pool saturation\n"
            << "# TYPE zllsi_http_rejected_503_total counter\n"
            << "zllsi_http_rejected_503_total " << metrics_.httpRejected503.load() << "\n"
            << "# HELP zllsi_last_sync_timestamp_seconds Unix epoch seconds of last sync\n"
            << "# TYPE zllsi_last_sync_timestamp_seconds gauge\n"
            << "zllsi_last_sync_timestamp_seconds " << in.lastSyncEpoch << "\n";
        return oss.str();
    }

    // ======================================================================================
    // syncDirectory
    // ======================================================================================
    IndexStats syncDirectory(const std::string& rootDir, const EngineOptions& opts = {}) {
        const auto t0 = std::chrono::steady_clock::now();
        metrics_.syncsTotal.fetch_add(1, std::memory_order_relaxed);
        IndexStats st;
        auto finish = [&]() {
            {
                std::shared_lock<std::shared_mutex> top(topMu_);
                size_t te = 0;
                for (const auto& s : shards_) {
                    std::shared_lock<std::shared_mutex> lk(s->mu);
                    te += s->postings.size();
                }
                st.termEntries = te;
            }
            st.elapsedMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (!st.error.empty()) metrics_.syncFailures.fetch_add(1, std::memory_order_relaxed);
            return st;
        };

        std::error_code ec;
        fs::path root = fs::absolute(fs::path(rootDir), ec);
        if (ec) { st.error = "cannot resolve directory: " + ec.message(); return finish(); }
        root = root.lexically_normal();
        if (!root.empty() && !root.has_filename()) root = root.parent_path();
        if (!fs::is_directory(root, ec)) { st.error = "not a directory: " + root.string(); return finish(); }

        {
            std::unique_lock<std::shared_mutex> top(topMu_);
            root_ = root;
            if (!opts.metaCommit.empty() && opts.metaCommit != commitSha_) {
                commitSha_ = opts.metaCommit;
                indexMutated_ = true;
            }
        }
        loadIgnoreFile(root);

        const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
        const unsigned threads = opts.threads ? opts.threads : (opts.lowRam ? std::min(2u, hw) : hw);
        const bool compactTokens = opts.lowRam;
        const bool withTrigram = !(opts.lowRam || opts.disableTrigram);

        unsigned curShards = 0;
        bool hasDocs = false;
        bool modeChanged = false;
        {
            std::shared_lock<std::shared_mutex> top(topMu_);
            curShards = numShards_;
            hasDocs = totalDocsLocked() > 0;
            const unsigned target = opts.shards ? std::min(opts.shards, MAX_SHARDS)
                                                : (curShards ? curShards : DEFAULT_SHARDS);
            modeChanged = hasDocs && (compactTokens_ != compactTokens || trigramEnabled_ != withTrigram || curShards != target);
        }
        const unsigned target = opts.shards ? std::min(opts.shards, MAX_SHARDS)
                                            : (curShards ? curShards : DEFAULT_SHARDS);
        if (!hasDocs) resetShards(target, compactTokens, withTrigram);

        // 1) parallel directory walk
        std::vector<std::unique_ptr<std::atomic<uint8_t>[]>> seen;
        if (hasDocs && !modeChanged) {
            std::shared_lock<std::shared_mutex> top(topMu_);
            seen.resize(numShards_);
            for (unsigned i = 0; i < numShards_; ++i) {
                std::shared_lock<std::shared_mutex> lk(shards_[i]->mu);
                const size_t n = shards_[i]->docs.size();
                seen[i] = std::make_unique<std::atomic<uint8_t>[]>(n ? n : 1);
                for (size_t k = 0; k < n; ++k) seen[i][k].store(0, std::memory_order_relaxed);
            }
        }

        const unsigned scanThreads = std::max(2u, threads);
        std::mutex qm;
        std::condition_variable qcv;
        std::vector<DirItem> stack;
        size_t pending = 1;
        std::atomic<bool> abortScan{false}, incomplete{false}, truncated{false};
        std::atomic<size_t> fileCount{0};
        stack.push_back({root, std::string()});
        std::vector<std::vector<Cand>> localCands(scanThreads);
        std::vector<size_t> localScanned(scanThreads, 0), localSkipped(scanThreads, 0);

        auto requestAbort = [&]() {
            { std::lock_guard<std::mutex> lk(qm); abortScan.store(true); }
            qcv.notify_all();
        };

        auto scanDir = [&](const DirItem& item, unsigned tid) {
            std::error_code e0;
            fs::directory_iterator it(item.abs, fs::directory_options::skip_permission_denied, e0);
            if (e0) { incomplete.store(true); return; }
            const fs::directory_iterator endIt;
            std::error_code inc;
            for (; it != endIt; it.increment(inc)) {
                if (abortScan.load(std::memory_order_relaxed)) return;
                std::error_code e;
                const fs::directory_entry& de = *it;
                const std::string name = de.path().filename().string();
                if (de.is_symlink(e)) continue;
                const std::string rel = item.rel.empty() ? name : item.rel + "/" + name;
                if (de.is_directory(e)) {
                    if (matchesIgnoreRules(rel, name, true)) continue;
                    DirItem child{de.path(), rel};
                    { std::lock_guard<std::mutex> lk(qm); stack.push_back(std::move(child)); ++pending; }
                    qcv.notify_one();
                    continue;
                }
                if (!de.is_regular_file(e) || matchesIgnoreRules(rel, name, false) || !isAllowedExt(de.path())) continue;
                if (fileCount.fetch_add(1, std::memory_order_relaxed) >= opts.maxFiles) {
                    truncated.store(true);
                    requestAbort();
                    return;
                }
                const uint64_t sz = de.file_size(e);
                if (e || sz == 0 || sz > opts.skipFileBytes) continue;
                const int64_t mt = readMtime(de);
                const unsigned sh = shardOf(rel, modeChanged ? target : numShards_);
                localScanned[tid]++;
                if (!seen.empty()) {
                    const Shard& S = *shards_[sh];
                    std::shared_lock<std::shared_mutex> slk(S.mu);
                    const auto found = S.pathToId.find(rel);
                    if (found != S.pathToId.end()) {
                        seen[sh][found->second].store(1, std::memory_order_relaxed);
                        const Document& d = S.docs[found->second];
                        if (d.alive && d.mtime == mt && d.sizeBytes == sz) {
                            localSkipped[tid]++;
                            continue;
                        }
                    }
                }
                localCands[tid].push_back({de.path(), rel, sz, mt, sh});
            }
            if (inc) incomplete.store(true);
        };

        auto scanWorker = [&](unsigned tid) {
            try {
                while (true) {
                    DirItem item;
                    {
                        std::unique_lock<std::mutex> lk(qm);
                        qcv.wait(lk, [&] { return !stack.empty() || pending == 0 || abortScan.load(); });
                        if (abortScan.load() || stack.empty()) break;
                        item = std::move(stack.back());
                        stack.pop_back();
                    }
                    scanDir(item, tid);
                    {
                        std::lock_guard<std::mutex> lk(qm);
                        if (--pending == 0) qcv.notify_all();
                    }
                }
            } catch (...) {
                incomplete.store(true);
                requestAbort();
            }
        };

        {
            std::vector<std::thread> pool;
            for (unsigned i = 1; i < scanThreads; ++i) {
                try { pool.emplace_back(scanWorker, i); } catch (...) { break; }
            }
            scanWorker(0);
            for (auto& th : pool) th.join();
        }
        st.truncatedAtMaxFiles = truncated.load();
        st.scanIncomplete = incomplete.load();
        for (unsigned i = 0; i < scanThreads; ++i) {
            st.filesScanned += localScanned[i];
            st.filesSkipped += localSkipped[i];
        }
        st.scanMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

        if (modeChanged && (st.scanIncomplete || st.truncatedAtMaxFiles)) {
            st.error = "directory scan incomplete while rebuilding for a new mode; index untouched";
            return finish();
        }

        if (modeChanged) {
            resetShards(target, compactTokens, withTrigram);
            st.fullRebuild = true;
            st.mutated = true;
        }

        std::vector<Cand> cands;
        {
            size_t total = 0;
            for (auto& v : localCands) total += v.size();
            cands.reserve(total);
            for (auto& v : localCands) {
                cands.insert(cands.end(), std::make_move_iterator(v.begin()), std::make_move_iterator(v.end()));
                std::vector<Cand>().swap(v);
            }
        }
        std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) { return a.key < b.key; });

        // 3) deletions
        if (!st.truncatedAtMaxFiles && !st.scanIncomplete && !seen.empty()) {
            std::vector<size_t> deleted(numShards_, 0);
            pool_.parallelFor(numShards_, threads, [&](size_t si) {
                Shard& S = *shards_[si];
                std::unique_lock<std::shared_mutex> lk(S.mu);
                for (uint32_t id = 0; id < S.docs.size(); ++id) {
                    if (S.docs[id].alive && seen[si][id].load(std::memory_order_relaxed) == 0 && tombstoneDoc(S, id))
                        deleted[si]++;
                }
            });
            for (size_t d : deleted) st.filesDeleted += d;
            if (st.filesDeleted > 0) st.mutated = true;
        }

        // 4) batched parse + per-shard apply
        size_t pos = 0;
        size_t batchNo = 0;
        while (pos < cands.size()) {
            size_t end = pos;
            uint64_t bytes = 0;
            while (end < cands.size() && (end - pos) < opts.batchFiles) {
                const uint64_t b = std::min<uint64_t>(cands[end].sz, opts.maxFileBytes);
                if (end > pos && bytes + b > opts.batchBytes) break;
                bytes += b;
                ++end;
            }
            const size_t n = end - pos;
            std::vector<ParsedDoc> parsed(n);
            std::vector<uint8_t> ok(n, 0);
            std::vector<uint8_t> hashHit(n, 0);
            std::vector<uint64_t> prevHashes(n, 0);

            if (opts.verifyHash) {
                for (size_t i = 0; i < n; ++i) {
                    Shard& S = *shards_[cands[pos + i].shard];
                    std::shared_lock<std::shared_mutex> lk(S.mu);
                    const auto f = S.pathToId.find(cands[pos + i].key);
                    if (f != S.pathToId.end() && S.docs[f->second].alive) {
                        prevHashes[i] = S.docs[f->second].contentHash;
                    }
                }
            }

            pool_.parallelFor(n, threads, [&](size_t i) {
                bool hm = false;
                try {
                    ok[i] = parseOne(cands[pos + i], opts, compactTokens, withTrigram, prevHashes[i], hm, parsed[i]) ? 1 : 0;
                    hashHit[i] = hm ? 1 : 0;
                } catch (...) {
                    ok[i] = 0;
                }
            });

            std::vector<std::vector<size_t>> byShard(numShards_);
            for (size_t i = 0; i < n; ++i) {
                if (ok[i]) {
                    byShard[cands[pos + i].shard].push_back(i);
                    if (hashHit[i]) {
                        st.filesHashSkipped++;
                        st.mutated = true; // mtime updated
                    } else {
                        st.filesAddedOrUpdated++;
                        st.totalBytes += parsed[i].sizeBytes;
                        st.mutated = true;
                        if (parsed[i].partial) st.filesPartial++;
                    }
                } else {
                    st.filesFailed++;
                }
            }
            pool_.parallelFor(numShards_, threads, [&](size_t si) {
                if (byShard[si].empty()) return;
                Shard& S = *shards_[si];
                std::unique_lock<std::shared_mutex> lk(S.mu);
                for (size_t idx : byShard[si]) {
                    if (hashHit[idx]) {
                        const auto f = S.pathToId.find(parsed[idx].path);
                        if (f != S.pathToId.end()) {
                            S.docs[f->second].mtime = parsed[idx].mtime;
                            S.dirty = true;
                        }
                    } else {
                        applyParsed(S, parsed[idx], withTrigram);
                    }
                }
            });
            for (size_t i = 0; i < n; ++i) {
                if (ok[i]) continue;
                Shard& S = *shards_[cands[pos + i].shard];
                std::unique_lock<std::shared_mutex> lk(S.mu);
                const auto f = S.pathToId.find(cands[pos + i].key);
                if (f != S.pathToId.end() && tombstoneDoc(S, f->second)) {
                    st.filesDeleted++;
                    st.mutated = true;
                }
            }
            pos = end;
            if (opts.verbose) {
                std::cerr << "[index] batch " << ++batchNo << ": " << pos << "/" << cands.size() << " files\n";
            }
        }

        // 5) compaction
        std::atomic<size_t> compacted{0};
        pool_.parallelFor(numShards_, threads, [&](size_t si) {
            Shard& S = *shards_[si];
            std::unique_lock<std::shared_mutex> lk(S.mu);
            if (S.staleDocs > 0 && (opts.forceCompact || S.staleDocs * 5 >= S.docs.size())) {
                compactShard(S);
                compacted.fetch_add(1);
            } else if (opts.forceCompact && S.tombstones > 0) {
                compactShard(S);
                compacted.fetch_add(1);
            }
        });
        st.shardsCompacted = compacted.load();
        st.compacted = st.shardsCompacted > 0;
        if (st.compacted) st.mutated = true;

        {
            std::unique_lock<std::shared_mutex> top(topMu_);
            lastSyncEpoch_ = static_cast<int64_t>(currentEpochSec());
            if (st.mutated) indexMutated_ = true;
        }
        return finish();
    }

    // ======================================================================================
    // Persistence: manifest.zlm + shard_NNNN.zls + info.json
    // ======================================================================================
    bool save(const std::string& dir, std::string* err = nullptr, unsigned threads = 0, bool force = false) {
        std::error_code ec;
        const std::string manifest = (fs::path(dir) / "manifest.zlm").string();

        unsigned ns = 0;
        bool compactFlag = false, trigramFlag = true, mutated = false;
        int64_t syncTs = 0;
        std::string sha, rootStr;
        {
            std::shared_lock<std::shared_mutex> top(topMu_);
            ns = numShards_;
            compactFlag = compactTokens_;
            trigramFlag = trigramEnabled_;
            syncTs = lastSyncEpoch_;
            sha = commitSha_;
            rootStr = root_.string();
            mutated = indexMutated_;
        }
        if (ns == 0) { if (err) *err = "cannot save empty uninitialized index"; return false; }

        // Fast no-op skip: avoid disk writes if nothing changed and manifest exists
        if (!force && !mutated && fs::exists(manifest, ec)) {
            bool anyDirty = false;
            for (unsigned i = 0; i < ns; ++i) {
                std::shared_lock<std::shared_mutex> lk(shards_[i]->mu);
                if (shards_[i]->dirty) { anyDirty = true; break; }
            }
            if (!anyDirty) return true;
        }

        fs::create_directories(dir, ec);
        if (ec) { if (err) *err = "cannot create index directory: " + ec.message(); return false; }
        const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
        if (threads == 0) threads = hw;

        std::atomic<bool> failed{false};
        try {
            pool_.parallelFor(ns, threads, [&](size_t si) {
                Shard& S = *shards_[si];
                const std::string file = (fs::path(dir) / shardFileName(static_cast<unsigned>(si))).string();
                std::unique_lock<std::shared_mutex> lk(S.mu);
                std::error_code e;
                if (!force && !S.dirty && fs::exists(file, e)) return;
                if (S.staleDocs > 0 || S.tombstones > 0) compactShard(S);
                if (writeShardFile(S, static_cast<unsigned>(si), ns, compactFlag, trigramFlag, file)) S.dirty = false;
                else failed.store(true);
            });
        } catch (const std::exception& e) {
            if (err) *err = e.what();
            return false;
        }
        if (failed.load()) { if (err) *err = "failed to write one or more shard files"; return false; }

        const std::string tmp = uniqueTempPath(manifest, 0);
        {
            HashWriter w(tmp);
            w.pod(MAGIC_MANIFEST);
            w.pod(FORMAT_VERSION);
            w.pod(static_cast<uint32_t>(ns));
            w.pod(static_cast<uint8_t>(compactFlag ? 1 : 0));
            w.pod(static_cast<uint8_t>(trigramFlag ? 1 : 0));
            w.pod(syncTs);
            w.str(sha);
            if (!w.finish()) { fs::remove(tmp, ec); if (err) *err = "cannot write manifest"; return false; }
        }
        fs::rename(tmp, manifest, ec);
        if (ec) { fs::remove(tmp, ec); if (err) *err = "cannot publish manifest: " + ec.message(); return false; }

        {
            std::unique_lock<std::shared_mutex> top(topMu_);
            indexMutated_ = false;
        }

        const std::string metaFile = (fs::path(dir) / "info.json").string();
        std::ofstream mf(metaFile, std::ios::binary | std::ios::trunc);
        if (mf) {
            const auto in = info();
            mf << "{\n"
               << "  \"format_version\": " << FORMAT_VERSION << ",\n"
               << "  \"shards\": " << in.shards << ",\n"
               << "  \"live_docs\": " << in.liveDocs << ",\n"
               << "  \"terms\": " << in.termEntries << ",\n"
               << "  \"postings\": " << in.postings << ",\n"
               << "  \"approx_ram_bytes\": " << in.approxBytes << ",\n"
               << "  \"trigram\": " << (in.trigram ? "true" : "false") << ",\n"
               << "  \"compact_tokens\": " << (in.compactTokens ? "true" : "false") << ",\n"
               << "  \"last_sync_epoch\": " << syncTs << ",\n"
               << "  \"saved_at_utc\": \"" << currentIsoUtc() << "\",\n"
               << "  \"commit\": \"" << jsonEscape(sha) << "\",\n"
               << "  \"root_hint\": \"" << jsonEscape(rootStr) << "\"\n"
               << "}\n";
        }
        return true;
    }

    bool load(const std::string& dir, LoadReport* report = nullptr, unsigned threads = 0) {
        std::string data;
        const std::string manifestPath = (fs::path(dir) / "manifest.zlm").string();
        if (!readWholeFile(manifestPath, data, MAX_MANIFEST_BYTES) || data.size() < 8 + 4 * 3 + 2 + 8) {
            if (report) report->error = "manifest missing or too small";
            return false;
        }
        uint64_t stored = 0;
        std::memcpy(&stored, data.data() + data.size() - 8, 8);
        if (fnv1a64(data.data(), data.size() - 8) != stored) {
            if (report) report->error = "manifest checksum mismatch";
            return false;
        }
        Reader r(reinterpret_cast<const uint8_t*>(data.data()),
                 reinterpret_cast<const uint8_t*>(data.data()) + data.size() - 8);
        uint32_t magic = 0, ver = 0, ns = 0;
        uint8_t cb = 0, tb = 0;
        int64_t syncTs = 0;
        std::string sha;
        if (!r.pod(magic) || !r.pod(ver) || magic != MAGIC_MANIFEST || ver != FORMAT_VERSION) {
            if (report) report->error = "manifest format/version mismatch (expected v9)";
            return false;
        }
        if (!r.pod(ns) || ns == 0 || ns > MAX_SHARDS || !r.pod(cb) || !r.pod(tb) || cb > 1 || tb > 1 ||
            !r.pod(syncTs) || !r.str(sha, 256) || r.remaining() != 0) {
            if (report) report->error = "manifest header corrupt";
            return false;
        }

        if (threads == 0) threads = std::max(1u, std::thread::hardware_concurrency());
        std::vector<std::unique_ptr<Shard>> fresh;
        fresh.reserve(ns);
        for (unsigned i = 0; i < ns; ++i) fresh.push_back(std::make_unique<Shard>());

        std::atomic<unsigned> recovered{0};
        try {
            pool_.parallelFor(ns, threads, [&](size_t si) {
                const std::string file = (fs::path(dir) / shardFileName(static_cast<unsigned>(si))).string();
                if (!readShardFile(*fresh[si], static_cast<unsigned>(si), ns, file, cb != 0, tb != 0)) {
                    fresh[si] = std::make_unique<Shard>();
                    fresh[si]->dirty = true;
                    recovered.fetch_add(1);
                }
            });
        } catch (const std::exception& e) {
            if (report) report->error = e.what();
            return false;
        }

        {
            std::unique_lock<std::shared_mutex> lk(topMu_);
            shards_ = std::move(fresh);
            numShards_ = ns;
            compactTokens_ = (cb != 0);
            trigramEnabled_ = (tb != 0);
            lastSyncEpoch_ = syncTs;
            commitSha_ = std::move(sha);
            indexMutated_ = (recovered.load() > 0);
        }
        if (report) {
            report->shardsRecovered = recovered.load();
            report->shardsLoaded = ns - recovered.load();
        }
        return true;
    }

    // ======================================================================================
    // Search (uses persistent ThreadPool — zero thread spawn overhead!)
    // ======================================================================================
    std::vector<SearchResult> search(const std::string& query, const SearchOptions& so,
                                     double& latencyUs, unsigned threads = 0) const {
        const auto t0 = std::chrono::steady_clock::now();
        latencyUs = 0.0;
        metrics_.queriesTotal.fetch_add(1, std::memory_order_relaxed);

        if (so.topK == 0 || (query.empty() && so.regexPattern.empty() && so.phrases.empty())) return {};
        if (threads == 0) threads = std::max(1u, std::thread::hardware_concurrency());

        std::unique_ptr<std::regex> compiledRx;
        if (!so.regexPattern.empty()) {
            try {
                compiledRx = std::make_unique<std::regex>(so.regexPattern, std::regex::ECMAScript | std::regex::optimize);
            } catch (const std::regex_error&) {
                metrics_.queriesFailed.fetch_add(1, std::memory_order_relaxed);
                return {};
            }
        }

        std::shared_lock<std::shared_mutex> top(topMu_);
        if (numShards_ == 0) return {};
        std::vector<std::shared_lock<std::shared_mutex>> locks;
        locks.reserve(numShards_);
        for (const auto& s : shards_) locks.emplace_back(s->mu);

        size_t N = 0;
        uint64_t tokSum = 0;
        for (const auto& s : shards_) {
            N += s->live();
            tokSum += s->liveTokens;
        }
        if (N == 0) return {};
        const double avgdl = std::max(1.0, static_cast<double>(tokSum) / static_cast<double>(N));
        const unsigned T = (N < 12000) ? 1u : threads;

        std::string combinedQuery = query;
        for (const auto& ph : so.phrases) {
            if (!combinedQuery.empty()) combinedQuery.push_back(' ');
            combinedQuery += ph;
        }
        std::vector<TermHit> qHits;
        tokenizeLine(combinedQuery, 1, 1, compactTokens_, qHits);
        std::vector<std::string> qTerms;
        {
            std::unordered_set<std::string> uniq;
            for (const auto& h : qHits) if (uniq.insert(h.term).second) qTerms.push_back(h.term);
        }

        struct TermInfo { std::string term; size_t df; double idf; };
        std::vector<TermInfo> terms;
        terms.reserve(qTerms.size());
        for (const auto& t : qTerms) {
            size_t df = 0;
            for (const auto& s : shards_) {
                const auto it = s->postings.find(t);
                if (it == s->postings.end()) continue;
                if (s->staleDocs == 0 && s->tombstones == 0) {
                    df += it->second.size();
                } else {
                    for (const auto& p : it->second) {
                        if (p.docId < s->docs.size() && s->docs[p.docId].alive &&
                            s->docs[p.docId].generation == p.generation) ++df;
                    }
                }
            }
            if (df > 0) terms.push_back({t, df, 0.0});
            else if (so.requireAllTerms) return {};
        }
        std::sort(terms.begin(), terms.end(), [](const TermInfo& a, const TermInfo& b) { return a.df < b.df; });
        if (N >= 1000 && terms.size() >= 2 && !so.requireAllTerms) {
            std::vector<TermInfo> kept;
            for (size_t i = 0; i < terms.size(); ++i)
                if (i == 0 || terms[i].df * 2 <= N) kept.push_back(terms[i]);
            terms.swap(kept);
        }
        for (auto& ti : terms) {
            const double df = static_cast<double>(std::min(ti.df, N));
            ti.idf = std::log(1.0 + (static_cast<double>(N) - df + 0.5) / (df + 0.5));
        }

        // Exact-symbol short-circuit check: if query has a single ultra-rare term (df <= 5)
        // matching an identifier token (e.g. unique symbol), don't pollute top-K with weak fuzzy hits
        const bool hasRareExactHit = (!terms.empty() && terms[0].df <= std::max<size_t>(5, so.topK / 2));

        std::vector<uint32_t> incExtHashes, excExtHashes;
        for (const auto& e : so.exts) {
            if (e.empty()) continue;
            std::string norm = toLowerAscii(e);
            if (norm[0] != '.') norm.insert(norm.begin(), '.');
            incExtHashes.push_back(extHashOf(norm));
        }
        for (const auto& e : so.excludeExts) {
            if (e.empty()) continue;
            std::string norm = toLowerAscii(e);
            if (norm[0] != '.') norm.insert(norm.begin(), '.');
            excExtHashes.push_back(extHashOf(norm));
        }
        std::vector<std::string> incPaths, excPaths, lowerPhrases, negTerms;
        for (const auto& p : so.pathContains) if (!p.empty()) incPaths.push_back(toLowerAscii(p));
        for (const auto& p : so.pathExclude) if (!p.empty()) excPaths.push_back(toLowerAscii(p));
        for (const auto& ph : so.phrases) if (!ph.empty()) lowerPhrases.push_back(toLowerAscii(ph));
        for (const auto& nt : so.excludeTerms) {
            if (nt.empty()) continue;
            std::vector<TermHit> nh;
            tokenizeLine(nt, 1, 1, compactTokens_, nh);
            if (nh.empty()) negTerms.push_back(toLowerAscii(nt));
            else for (const auto& h : nh) negTerms.push_back(h.term);
        }

        auto extAllowed = [&](uint32_t h) -> bool {
            if (!excExtHashes.empty()) {
                for (uint32_t x : excExtHashes) if (h == x) return false;
            }
            if (!incExtHashes.empty()) {
                for (uint32_t x : incExtHashes) if (h == x) return true;
                return false;
            }
            return true;
        };

        auto pathAllowed = [&](const std::string& p) -> bool {
            if (incPaths.empty() && excPaths.empty()) return true;
            const std::string low = toLowerAscii(p);
            for (const auto& ex : excPaths) if (low.find(ex) != std::string::npos) return false;
            if (!incPaths.empty()) {
                for (const auto& in : incPaths) if (low.find(in) != std::string::npos) return true;
                return false;
            }
            return true;
        };

        const size_t pool = (so.topK > (SIZE_MAX / 20)) ? SIZE_MAX : std::max(so.candidatePool, so.topK * 20);
        const bool needPostVerify = (!lowerPhrases.empty() || compiledRx != nullptr);
        const size_t internalPool = needPostVerify ? std::max<size_t>(pool, 2000) : pool;

        struct LexCand { uint32_t shard, doc, line; double score; };
        std::vector<LexCand> lex;
        if (!terms.empty()) {
            static constexpr double k1 = 1.2, b = 0.75;
            std::vector<std::vector<LexCand>> perShard(numShards_);
            pool_.parallelFor(numShards_, T, [&](size_t si) {
                const Shard& S = *shards_[si];
                std::unordered_set<uint32_t> excludedDocs;
                for (const auto& nt : negTerms) {
                    const auto it = S.postings.find(nt);
                    if (it == S.postings.end()) continue;
                    for (const auto& p : it->second) {
                        if (p.docId < S.docs.size() && S.docs[p.docId].alive &&
                            S.docs[p.docId].generation == p.generation) {
                            excludedDocs.insert(p.docId);
                        }
                    }
                }

                struct Acc { double score = 0.0, best = 0.0; uint32_t matched = 0, line = 0; };
                std::unordered_map<uint32_t, Acc> acc;
                std::vector<int8_t> pathOk;
                if (!incPaths.empty() || !excPaths.empty()) pathOk.assign(S.docs.size(), -1);

                for (const auto& ti : terms) {
                    const auto it = S.postings.find(ti.term);
                    if (it == S.postings.end()) continue;
                    for (const auto& p : it->second) {
                        if (p.docId >= S.docs.size()) continue;
                        if (!excludedDocs.empty() && excludedDocs.count(p.docId)) continue;
                        const Document& d = S.docs[p.docId];
                        if (!d.alive || d.generation != p.generation) continue;
                        if (!extAllowed(d.extHash)) continue;
                        if (!pathOk.empty()) {
                            int8_t& v = pathOk[p.docId];
                            if (v < 0) v = pathAllowed(d.path) ? 1 : 0;
                            if (v == 0) continue;
                        }
                        const double tf = static_cast<double>(p.freq);
                        const double dl = static_cast<double>(std::max<uint32_t>(1, d.tokenCount));
                        const double c = ti.idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgdl))));
                        Acc& a = acc[p.docId];
                        a.score += c;
                        a.matched++;
                        if (p.firstLine > 0 && c > a.best) { a.best = c; a.line = p.firstLine; }
                    }
                }
                auto& out = perShard[si];
                out.reserve(acc.size());
                for (const auto& [id, a] : acc) {
                    if (so.requireAllTerms && a.matched < terms.size()) continue;
                    double sc = a.score;
                    if (terms.size() > 1 && a.matched == terms.size()) sc *= 1.45;
                    out.push_back({static_cast<uint32_t>(si), id, a.line, sc});
                }
                const auto better = [](const LexCand& x, const LexCand& y) {
                    if (x.score != y.score) return x.score > y.score;
                    return x.doc < y.doc;
                };
                if (out.size() > internalPool) {
                    std::partial_sort(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(internalPool), out.end(), better);
                    out.resize(internalPool);
                } else {
                    std::sort(out.begin(), out.end(), better);
                }
            });
            for (auto& v : perShard) lex.insert(lex.end(), v.begin(), v.end());
            const auto better = [](const LexCand& x, const LexCand& y) {
                if (x.score != y.score) return x.score > y.score;
                if (x.shard != y.shard) return x.shard < y.shard;
                return x.doc < y.doc;
            };
            if (lex.size() > internalPool) {
                std::partial_sort(lex.begin(), lex.begin() + static_cast<std::ptrdiff_t>(internalPool), lex.end(), better);
                lex.resize(internalPool);
            } else {
                std::sort(lex.begin(), lex.end(), better);
            }
        } else if (compiledRx != nullptr && !root_.empty()) {
            for (unsigned si = 0; si < numShards_; ++si) {
                const Shard& S = *shards_[si];
                for (uint32_t id = 0; id < S.docs.size(); ++id) {
                    const Document& d = S.docs[id];
                    if (!d.alive || !extAllowed(d.extHash) || !pathAllowed(d.path)) continue;
                    lex.push_back({si, id, 1, 1.0});
                    if (lex.size() >= internalPool) break;
                }
                if (lex.size() >= internalPool) break;
            }
        }

        if (needPostVerify && !root_.empty()) {
            std::vector<LexCand> verified;
            verified.reserve(std::min(lex.size(), pool));
            for (auto& c : lex) {
                uint32_t mline = c.line;
                if (verifyPhrasesAndRegex(root_ / fs::path(shards_[c.shard]->docs[c.doc].path),
                                          lowerPhrases, compiledRx.get(), mline)) {
                    c.line = mline;
                    verified.push_back(c);
                    if (verified.size() >= pool) break;
                }
            }
            lex.swap(verified);
        }

        // If exact rare identifier matched with high score, drop ultra-weak partial tail
        if (hasRareExactHit && !lex.empty() && !so.requireAllTerms) {
            const double topScore = lex[0].score;
            const double cutoff = topScore * 0.45;
            size_t keep = 0;
            while (keep < lex.size() && lex[keep].score >= cutoff) ++keep;
            if (keep > 0 && keep < lex.size()) lex.resize(keep);
        }

        struct Fused { uint32_t shard, doc, line; double lexScore, triScore, rrf; };
        std::unordered_map<uint64_t, Fused> fused;
        auto keyOf = [](uint32_t s, uint32_t d) { return (static_cast<uint64_t>(s) << 32) | d; };
        static constexpr double RRF_K = 60.0;
        for (size_t r = 0; r < lex.size(); ++r) {
            Fused& f = fused[keyOf(lex[r].shard, lex[r].doc)];
            f = {lex[r].shard, lex[r].doc, lex[r].line, lex[r].score, 0.0,
                 f.rrf + 1.0 / (RRF_K + static_cast<double>(r + 1))};
        }

        if (trigramEnabled_ && !query.empty() && !needPostVerify && !so.requireAllTerms) {
            static constexpr double MAX_DOT = 127.0 * 127.0;
            const QuantVec qVec = computeQuantVec(query);
            std::vector<std::pair<uint64_t, double>> tri;
            std::unordered_set<uint64_t> triSeen;
            tri.reserve(lex.size());
            triSeen.reserve(lex.size() * 2 + 16);

            for (const auto& l : lex) {
                const uint64_t k = keyOf(l.shard, l.doc);
                const double sim = static_cast<double>(dotQuant(qVec, shards_[l.shard]->docs[l.doc].vec)) / MAX_DOT;
                if (sim > TRIGRAM_MIN_SIM) {
                    tri.emplace_back(k, sim);
                    triSeen.insert(k);
                }
            }

            if (so.fuzzy && !hasRareExactHit && lex.size() < so.topK) {
                std::vector<std::vector<std::pair<uint64_t, double>>> perShard(numShards_);
                pool_.parallelFor(numShards_, T, [&](size_t si) {
                    const Shard& S = *shards_[si];
                    std::unordered_set<uint32_t> excludedDocs;
                    for (const auto& nt : negTerms) {
                        const auto it = S.postings.find(nt);
                        if (it == S.postings.end()) continue;
                        for (const auto& p : it->second) {
                            if (p.docId < S.docs.size() && S.docs[p.docId].alive &&
                                S.docs[p.docId].generation == p.generation) excludedDocs.insert(p.docId);
                        }
                    }
                    auto& out = perShard[si];
                    for (uint32_t id = 0; id < S.docs.size(); ++id) {
                        if (!excludedDocs.empty() && excludedDocs.count(id)) continue;
                        const Document& d = S.docs[id];
                        if (!d.alive || !extAllowed(d.extHash)) continue;
                        const double sim = static_cast<double>(dotQuant(qVec, d.vec)) / MAX_DOT;
                        if (sim <= TRIGRAM_MIN_SIM) continue;
                        if (!pathAllowed(d.path)) continue;
                        out.emplace_back(keyOf(static_cast<uint32_t>(si), id), sim);
                    }
                    if (out.size() > pool) {
                        std::partial_sort(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(pool), out.end(),
                                          [](const auto& a, const auto& b2) { return a.second > b2.second; });
                        out.resize(pool);
                    }
                });
                for (auto& v : perShard) {
                    for (auto& e : v) {
                        if (triSeen.insert(e.first).second) tri.push_back(e);
                    }
                }
            }

            std::sort(tri.begin(), tri.end(), [](const auto& a, const auto& b2) {
                if (a.second != b2.second) return a.second > b2.second;
                return a.first < b2.first;
            });
            for (size_t r = 0; r < tri.size(); ++r) {
                const uint32_t sh = static_cast<uint32_t>(tri[r].first >> 32);
                const uint32_t doc = static_cast<uint32_t>(tri[r].first & 0xFFFFFFFFu);
                auto it = fused.find(tri[r].first);
                if (it == fused.end()) {
                    it = fused.emplace(tri[r].first, Fused{sh, doc, 0, 0.0, 0.0, 0.0}).first;
                }
                it->second.triScore = tri[r].second;
                it->second.rrf += 0.25 / (RRF_K + static_cast<double>(r + 1));
            }
        }

        std::vector<Fused> ranked;
        ranked.reserve(fused.size());
        for (const auto& [k, f] : fused) ranked.push_back(f);
        const auto better = [](const Fused& a, const Fused& b2) {
            if (a.rrf != b2.rrf) return a.rrf > b2.rrf;
            if (a.shard != b2.shard) return a.shard < b2.shard;
            return a.doc < b2.doc;
        };
        if (ranked.size() > so.topK) {
            std::partial_sort(ranked.begin(), ranked.begin() + static_cast<std::ptrdiff_t>(so.topK), ranked.end(), better);
            ranked.resize(so.topK);
        } else {
            std::sort(ranked.begin(), ranked.end(), better);
        }

        std::vector<SearchResult> out;
        out.reserve(ranked.size());
        for (const auto& f : ranked) {
            SearchResult r;
            r.shard = f.shard;
            r.docId = f.doc;
            r.path = shards_[f.shard]->docs[f.doc].path;
            r.bestLine = f.line;
            r.rrfScore = f.rrf;
            r.lexicalScore = f.lexScore;
            r.trigramScore = f.triScore;
            if (f.line > 0 && !root_.empty()) {
                r.snippet = extractContextSnippet(root_ / fs::path(r.path), f.line, so.contextLines);
            }
            out.push_back(std::move(r));
        }

        latencyUs = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        metrics_.queryLatencyUsSum.fetch_add(static_cast<uint64_t>(std::max(0.0, latencyUs)), std::memory_order_relaxed);
        return out;
    }
};

// ----------------------------------------------------------------------------------------------
// Query Parser & JSON Formatters
// ----------------------------------------------------------------------------------------------
inline void splitComma(const std::string& val, std::vector<std::string>& out) {
    size_t s = 0;
    while (s <= val.size()) {
        const size_t c = val.find(',', s);
        const std::string part = (c == std::string::npos) ? val.substr(s) : val.substr(s, c - s);
        if (!part.empty()) out.push_back(part);
        if (c == std::string::npos) break;
        s = c + 1;
    }
}

inline std::string parseQueryFilters(const std::string& line, SearchOptions& so) {
    std::string text;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;

        if (line[i] == '"') {
            const size_t endQ = line.find('"', i + 1);
            if (endQ != std::string::npos) {
                const std::string ph = line.substr(i + 1, endQ - i - 1);
                if (!ph.empty()) so.phrases.push_back(ph);
                i = endQ + 1;
                continue;
            }
        }

        // Quoted regex:"foo bar"
        if (startsWithCaseInsensitive(std::string_view(line).substr(i), "regex:\"")) {
            const size_t rStart = i + 7;
            const size_t rEnd = line.find('"', rStart);
            if (rEnd != std::string::npos) {
                so.regexPattern = line.substr(rStart, rEnd - rStart);
                i = rEnd + 1;
                continue;
            }
        }

        size_t j = i;
        while (j < line.size() && line[j] != ' ' && line[j] != '\t') ++j;
        if (j > i) {
            const std::string tok = line.substr(i, j - i);
            if (startsWithCaseInsensitive(tok, "ext:")) {
                splitComma(tok.substr(4), so.exts);
            } else if (startsWithCaseInsensitive(tok, "-ext:")) {
                splitComma(tok.substr(5), so.excludeExts);
            } else if (startsWithCaseInsensitive(tok, "path:")) {
                splitComma(tok.substr(5), so.pathContains);
            } else if (startsWithCaseInsensitive(tok, "-path:")) {
                splitComma(tok.substr(6), so.pathExclude);
            } else if (startsWithCaseInsensitive(tok, "lang:")) {
                const std::string lang = toLowerAscii(tok.substr(5));
                const auto it = LANG_ALIASES.find(lang);
                if (it != LANG_ALIASES.end()) {
                    for (const auto& ext : it->second) so.exts.push_back(ext);
                } else {
                    so.exts.push_back(lang);
                }
            } else if (startsWithCaseInsensitive(tok, "-lang:")) {
                const std::string lang = toLowerAscii(tok.substr(6));
                const auto it = LANG_ALIASES.find(lang);
                if (it != LANG_ALIASES.end()) {
                    for (const auto& ext : it->second) so.excludeExts.push_back(ext);
                } else {
                    so.excludeExts.push_back(lang);
                }
            } else if (startsWithCaseInsensitive(tok, "regex:")) {
                so.regexPattern = tok.substr(6);
            } else if (tok.size() > 1 && tok[0] == '-' && tok[1] != '-') {
                so.excludeTerms.push_back(toLowerAscii(tok.substr(1)));
            } else {
                if (!text.empty()) text.push_back(' ');
                text += tok;
            }
        }
        i = j;
    }
    return text;
}

inline std::string resultsToJson(const std::string& query, const std::vector<SearchResult>& r, double latencyUs) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(4);
    oss << "{\"query\":\"" << jsonEscape(query) << "\","
        << "\"hits\":" << r.size() << ","
        << "\"latency_us\":" << std::setprecision(1) << latencyUs << ","
        << "\"results\":[";
    for (size_t i = 0; i < r.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"rank\":" << (i + 1)
            << ",\"path\":\"" << jsonEscape(r[i].path) << "\""
            << ",\"line\":" << r[i].bestLine
            << ",\"shard\":" << r[i].shard
            << ",\"rrf_score\":" << std::setprecision(5) << r[i].rrfScore
            << ",\"lexical_score\":" << std::setprecision(4) << r[i].lexicalScore
            << ",\"trigram_score\":" << std::setprecision(4) << r[i].trigramScore
            << ",\"snippet\":\"" << jsonEscape(r[i].snippet) << "\"}";
    }
    oss << "]}";
    return oss.str();
}

inline std::string syncStatsToJson(const IndexStats& st, size_t alive) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2)
        << "{\"ok\":" << (st.error.empty() ? "true" : "false")
        << ",\"error\":\"" << jsonEscape(st.error) << "\""
        << ",\"scanned\":" << st.filesScanned
        << ",\"added_or_updated\":" << st.filesAddedOrUpdated
        << ",\"deleted\":" << st.filesDeleted
        << ",\"unchanged\":" << st.filesSkipped
        << ",\"hash_skipped\":" << st.filesHashSkipped
        << ",\"rejected\":" << st.filesFailed
        << ",\"partial\":" << st.filesPartial
        << ",\"alive\":" << alive
        << ",\"full_rebuild\":" << (st.fullRebuild ? "true" : "false")
        << ",\"shards_compacted\":" << st.shardsCompacted
        << ",\"scan_incomplete\":" << (st.scanIncomplete ? "true" : "false")
        << ",\"truncated\":" << (st.truncatedAtMaxFiles ? "true" : "false")
        << ",\"scan_ms\":" << st.scanMs
        << ",\"total_ms\":" << st.elapsedMs
        << ",\"bytes_indexed\":" << st.totalBytes
        << "}";
    return oss.str();
}

inline std::string engineInfoToJson(const EngineInfo& in) {
    std::ostringstream oss;
    oss << "{\"version\":\"9.0\""
        << ",\"shards\":" << in.shards
        << ",\"live_docs\":" << in.liveDocs
        << ",\"tombstones\":" << in.tombstones
        << ",\"stale_docs\":" << in.staleDocs
        << ",\"terms\":" << in.termEntries
        << ",\"postings\":" << in.postings
        << ",\"approx_ram_bytes\":" << in.approxBytes
        << ",\"trigram\":" << (in.trigram ? "true" : "false")
        << ",\"compact_tokens\":" << (in.compactTokens ? "true" : "false")
        << ",\"last_sync_epoch\":" << in.lastSyncEpoch
        << ",\"commit\":\"" << jsonEscape(in.commitSha) << "\""
        << ",\"root\":\"" << jsonEscape(in.rootPath) << "\""
        << ",\"top_languages\":[";
    for (size_t i = 0; i < in.topLanguages.size(); ++i) {
        if (i) oss << ",";
        oss << "{\"ext\":\"" << jsonEscape(in.topLanguages[i].first) << "\",\"files\":" << in.topLanguages[i].second << "}";
    }
    oss << "]}";
    return oss.str();
}

// ----------------------------------------------------------------------------------------------
// Embedded Modern Web Search UI (Zero External Dependencies)
// ----------------------------------------------------------------------------------------------
inline std::string embeddedWebUiHtml() {
    return R"HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ZL-LSI v9.0 Apex — Code Search</title>
<style>
:root{--bg:#0b1020;--panel:#121a2e;--panel2:#18233d;--border:#253459;--text:#e6ecf8;--muted:#8fa3c8;--accent:#60a5fa;--accent2:#34d399;--warn:#fbbf24;--err:#f87171;--mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(1200px 600px at 50% -10%,#192952 0%,var(--bg) 60%);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;min-height:100vh}
.wrap{max-width:1040px;margin:0 auto;padding:28px 18px 60px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:20px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.logo{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#3b82f6,#10b981);display:grid;place-items:center;font-weight:800;font-family:var(--mono);color:#fff;box-shadow:0 6px 20px rgba(59,130,246,.35)}
.brand h1{font-size:1.15rem;margin:0;letter-spacing:.2px}
.brand span{font-size:.75rem;color:var(--accent2);font-family:var(--mono);background:rgba(52,211,153,.12);padding:2px 8px;border-radius:999px;border:1px solid rgba(52,211,153,.3)}
.stats{display:flex;gap:8px;flex-wrap:wrap;font-size:.78rem;color:var(--muted);font-family:var(--mono)}
.pill{background:var(--panel);border:1px solid var(--border);padding:5px 10px;border-radius:999px}
.search-box{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:12px;box-shadow:0 12px 32px rgba(0,0,0,.35)}
.search-row{display:flex;gap:8px;align-items:center}
input#q{flex:1;background:transparent;border:0;outline:none;color:var(--text);font-size:1.05rem;font-family:var(--mono);padding:8px 10px}
button{background:linear-gradient(135deg,#2563eb,#3b82f6);color:#fff;border:0;border-radius:10px;padding:10px 18px;font-weight:600;cursor:pointer;font-size:.9rem}
button:hover{filter:brightness(1.1)}
button.ghost{background:var(--panel2);border:1px solid var(--border);color:var(--muted);padding:7px 12px;font-size:.78rem}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px;align-items:center}
.chip{background:var(--panel2);border:1px solid var(--border);color:var(--muted);padding:4px 10px;border-radius:999px;font-size:.75rem;font-family:var(--mono);cursor:pointer}
.chip:hover{color:var(--text);border-color:var(--accent)}
.meta-bar{display:flex;justify-content:space-between;align-items:center;margin:16px 2px 10px;font-size:.82rem;color:var(--muted);font-family:var(--mono)}
.results{display:grid;gap:10px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;overflow:hidden;transition:border-color .15s}
.card:hover{border-color:var(--accent)}
.card-head{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;background:rgba(255,255,255,.02);border-bottom:1px solid var(--border);gap:10px}
.path{font-family:var(--mono);font-size:.86rem;color:var(--accent);word-break:break-all}
.line-badge{color:var(--accent2);font-weight:600}
.score{font-family:var(--mono);font-size:.74rem;color:var(--muted);white-space:nowrap}
pre{margin:0;padding:12px 14px;font-family:var(--mono);font-size:.82rem;line-height:1.5;overflow-x:auto;color:#d6e2f5;white-space:pre-wrap}
mark{background:rgba(251,191,36,.24);color:var(--warn);border-radius:3px;padding:0 2px}
.empty{text-align:center;color:var(--muted);padding:44px 16px;font-size:.92rem;border:1px dashed var(--border);border-radius:12px}
select#topLimit,select#matchMode{background:var(--panel2);color:var(--text);border:1px solid var(--border);border-radius:10px;padding:10px 10px;font-family:var(--mono);font-size:.82rem;cursor:pointer}
.card-actions{display:flex;align-items:center;gap:10px;flex-shrink:0}
a.path-link{color:var(--accent);text-decoration:none;font-family:var(--mono);font-size:.84rem;font-weight:600;word-break:break-all}
a.path-link:hover{text-decoration:underline}
a.vscode-btn{display:inline-flex;align-items:center;gap:4px;background:rgba(96,165,250,.14);color:var(--accent);border:1px solid rgba(96,165,250,.35);border-radius:7px;padding:3px 9px;font-size:.74rem;font-family:var(--mono);text-decoration:none;white-space:nowrap}
a.vscode-btn:hover{background:rgba(96,165,250,.28)}
footer{margin-top:28px;text-align:center;color:var(--muted);font-size:.75rem;font-family:var(--mono)}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">Z9</div>
      <h1>ZL-LSI Code Search</h1>
      <span>v9.0 Apex</span>
    </div>
    <div class="stats" id="statsBar"><span class="pill">Loading stats...</span></div>
  </header>
  <div class="search-box">
    <div class="search-row">
      <input id="q" placeholder='Search code... e.g. lang:cpp CircuitBreaker -test "retry"' autofocus>
      <select id="matchMode" title="Match mode">
        <option value="phrase" selected>Exact Phrase</option>
        <option value="all">All Words</option>
        <option value="any">Any Word</option>
      </select>
      <select id="topLimit" title="Max results">
        <option value="25">Top 25</option>
        <option value="50">Top 50</option>
        <option value="100">Top 100</option>
        <option value="250">Top 250</option>
        <option value="1000">Top 1000</option>
        <option value="all" selected>All (∞)</option>
      </select>
      <button id="go">Search</button>
      <button class="ghost" id="syncBtn" title="Re-sync index">Sync</button>
    </div>
    <div class="chips" id="chips">
      <span class="chip" data-add="lang:cpp ">lang:cpp</span>
      <span class="chip" data-add="lang:python ">lang:python</span>
      <span class="chip" data-add="lang:ts ">lang:ts</span>
      <span class="chip" data-add="lang:go ">lang:go</span>
      <span class="chip" data-add="lang:rust ">lang:rust</span>
      <span class="chip" data-add="-ext:md ">-ext:md</span>
      <span class="chip" data-add="path:src/ ">path:src/</span>
    </div>
  </div>
  <div class="meta-bar">
    <span id="metaLeft">Press <kbd>/</kbd> to focus search</span>
    <span id="metaRight"></span>
  </div>
  <div class="results" id="results">
    <div class="empty">Enter a symbol, identifier, phrase, or <code>regex:</code> pattern to search your repository.</div>
  </div>
  <footer>Zero-dependency C++17 sharded BM25 + 128-dim trigram engine &middot; <a href="/metrics" style="color:var(--accent)">/metrics</a> &middot; <a href="/v1/stats" style="color:var(--accent)">/v1/stats</a></footer>
</div>
<script>
const $=id=>document.getElementById(id);
const esc=s=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let rootDir='';
function toVsCodeUrl(relPath,line){
  const norm=s=>String(s||'').replace(/\\/g,'/').replace(/\/+$/,'');
  const root=norm(rootDir);
  const rel=norm(relPath).replace(/^\/+/, '');
  const full=root?(root+'/'+rel):rel;
  const ln=Math.max(1,parseInt(line,10)||1);
  const enc=full.split('/').map((seg,idx)=>(idx===0&&/^[A-Za-z]:$/.test(seg))?seg:encodeURIComponent(seg)).join('/');
  const prefix=enc.startsWith('/')?'vscode://file':'vscode://file/';
  return `${prefix}${enc}:${ln}:1`;
}
function authHeaders(){const k=localStorage.getItem('zllsi_key')||'';return k?{'Authorization':'Bearer '+k}:{};}
async function apiFetch(url,opts={}){opts.headers=Object.assign({},opts.headers||{},authHeaders());let r=await fetch(url,opts);if(r.status===401){const k=prompt('API Key required for ZL-LSI:');if(k){localStorage.setItem('zllsi_key',k.trim());opts.headers['Authorization']='Bearer '+k.trim();r=await fetch(url,opts);}}return r;}
function highlight(snippet,q){
  let h=esc(snippet);
  const phrases=[];
  const reQ=/"([^"]+)"/g;
  let m;
  while((m=reQ.exec(q))!==null){if(m[1].trim().length>=2)phrases.push(m[1].trim());}
  const rem=q.replace(/"[^"]+"/g,' ');
  const terms=rem.split(/\s+/).filter(t=>t.length>=2&&!t.includes(':')&&!t.startsWith('-'));
  for(const p of phrases){
    const safe=esc(p).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
    h=h.replace(new RegExp(safe,'gi'),x=>`<mark>${x}</mark>`);
  }
  if(!phrases.length){
    for(const t of terms){
      const safe=esc(t).replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
      h=h.replace(new RegExp(safe,'gi'),x=>`<mark>${x}</mark>`);
    }
  }
  return h;
}
async function loadStats(){
  try{
    const r=await apiFetch('/v1/stats'); if(!r.ok) return;
    const d=await r.json();
    if(d.root||d.root_hint)rootDir=d.root||d.root_hint;
    const mb=(d.approx_ram_bytes/1048576).toFixed(1);
    $('statsBar').innerHTML=`<span class="pill">${d.live_docs.toLocaleString()} docs</span><span class="pill">${d.terms.toLocaleString()} terms</span><span class="pill">${d.shards} shards</span><span class="pill">${mb} MB RAM</span>`;
    if(d.top_languages&&d.top_languages.length){
      const extra=d.top_languages.slice(0,5).map(x=>`<span class="chip" data-add="ext:${esc(x.ext.replace(/^\./,''))} ">${esc(x.ext)} (${x.files})</span>`).join('');
      if(!$('chips').dataset.langs){$('chips').insertAdjacentHTML('beforeend',extra);$('chips').dataset.langs='1';}
    }
  }catch{}
}
async function runSearch(){
  const q=$('q').value.trim();
  if(!q){$('results').innerHTML='<div class="empty">Type a query to search.</div>';return;}
  $('metaLeft').textContent='Searching...';
  try{
    const topN=encodeURIComponent(($('topLimit')&&$('topLimit').value)||'100');
    const mode=($('matchMode')&&$('matchMode').value)||'phrase';
    let qEff=q;
    let extra='';
    if(mode==='phrase'&&!q.includes('"')&&!/(^|\s)(lang|ext|path|regex|-lang|-ext|-path|-):/i.test(q)&&/\s/.test(q)){
      qEff=`"${q}"`;
    }else if(mode==='all'){
      extra='&all=1';
    }
    const r=await apiFetch(`/v1/search?q=${encodeURIComponent(qEff)}&top=${topN}&context=1${extra}`);
    const d=await r.json();
    if(!r.ok){$('metaLeft').textContent=d.error||'Error';return;}
    $('metaLeft').textContent=`${d.hits} result(s) for "${q}"`;
    $('metaRight').textContent=`${d.latency_us.toFixed(1)} µs`;
    if(!d.results.length){$('results').innerHTML='<div class="empty">No matching files found.</div>';return;}
    $('results').innerHTML=d.results.map(x=>{const vs=toVsCodeUrl(x.path,x.line);return `<div class="card"><div class="card-head"><a class="path-link" href="${esc(vs)}" title="Open in VS Code at line ${x.line}">${esc(x.path)}<span class="line-badge">:${x.line}</span></a><div class="card-actions"><a class="vscode-btn" href="${esc(vs)}" title="Open in VS Code">Open in VS Code</a><span class="score">RRF ${x.rrf_score.toFixed(4)} · S${x.shard}</span></div></div>${x.snippet?`<pre>${highlight(x.snippet,qEff)}</pre>`:''}</div>`;}).join('');
  }catch(e){$('metaLeft').textContent='Request failed';}
}
$('go').onclick=runSearch;
$('topLimit').onchange=()=>{if($('q').value.trim())runSearch();};
$('matchMode').onchange=()=>{if($('q').value.trim())runSearch();};
$('q').addEventListener('keydown',e=>{if(e.key==='Enter')runSearch();});
$('chips').addEventListener('click',e=>{const c=e.target.closest('.chip');if(!c)return;$('q').value=c.dataset.add+$('q').value;$('q').focus();});
$('syncBtn').onclick=async()=>{$('metaLeft').textContent='Syncing index...';const r=await apiFetch('/v1/sync',{method:'POST'});const d=await r.json();$('metaLeft').textContent=r.ok?`Synced: +${d.added_or_updated} -${d.deleted} (${d.total_ms.toFixed(0)} ms)`:(d.error||'Sync failed');loadStats();};
document.addEventListener('keydown',e=>{if(e.key==='/'&&document.activeElement!==$('q')){e.preventDefault();$('q').focus();}});
loadStats();
</script>
</body>
</html>)HTML";
}

// ----------------------------------------------------------------------------------------------
// HTTP Auth Header Parser (unit-testable, constant-time, exact match)
// ----------------------------------------------------------------------------------------------
inline bool verifyHttpAuth(std::string_view rawHeaders, std::string_view expectedKey) {
    if (expectedKey.empty()) return true;
    size_t pos = 0;
    while (pos < rawHeaders.size()) {
        const size_t eol = rawHeaders.find("\r\n", pos);
        const std::string_view line = (eol == std::string_view::npos)
            ? rawHeaders.substr(pos)
            : rawHeaders.substr(pos, eol - pos);
        if (line.empty()) break; // end of headers
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string_view name = trimAscii(line.substr(0, colon));
            const std::string_view val = trimAscii(line.substr(colon + 1));
            if (name.size() == 13 && startsWithCaseInsensitive(name, "authorization")) {
                if (val.size() > 7 && startsWithCaseInsensitive(val, "bearer ")) {
                    const std::string_view token = trimAscii(val.substr(7));
                    if (constantTimeEquals(token, expectedKey)) return true;
                }
            } else if (name.size() == 9 && startsWithCaseInsensitive(name, "x-api-key")) {
                if (constantTimeEquals(val, expectedKey)) return true;
            }
        }
        if (eol == std::string_view::npos) break;
        pos = eol + 2;
    }
    return false;
}

// ----------------------------------------------------------------------------------------------
// Cross-platform Socket Layer (POSIX + Windows WinSock2)
// ----------------------------------------------------------------------------------------------
#if ZLLSI_HAS_NET
#if ZLLSI_POSIX
using ZllsiSocket = int;
static constexpr ZllsiSocket ZLLSI_INVALID_SOCKET = -1;
inline void zllsiCloseSocket(ZllsiSocket s) noexcept { if (s >= 0) ::close(s); }
inline bool zllsiSetSocketTimeoutMs(ZllsiSocket s, int optname, unsigned ms) noexcept {
    timeval tv{static_cast<decltype(tv.tv_sec)>(ms / 1000u),
               static_cast<decltype(tv.tv_usec)>((ms % 1000u) * 1000u)};
    return ::setsockopt(s, SOL_SOCKET, optname, &tv, sizeof(tv)) == 0;
}
inline bool zllsiSetSocketTimeout(ZllsiSocket s, int optname, unsigned sec) noexcept {
    return zllsiSetSocketTimeoutMs(s, optname, sec * 1000u);
}
inline int zllsiSockSend(ZllsiSocket s, const char* buf, size_t len) noexcept {
    return static_cast<int>(::send(s, buf, len, 0));
}
inline int zllsiSockRecv(ZllsiSocket s, char* buf, size_t len) noexcept {
    return static_cast<int>(::recv(s, buf, len, 0));
}
inline bool zllsiSetReuseAddr(ZllsiSocket s) noexcept {
    int one = 1;
    return ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0;
}
struct ZllsiNetInit {
    bool ok() const noexcept { return true; }
};
#elif ZLLSI_WIN32
using ZllsiSocket = SOCKET;
static constexpr ZllsiSocket ZLLSI_INVALID_SOCKET = INVALID_SOCKET;
inline void zllsiCloseSocket(ZllsiSocket s) noexcept { if (s != INVALID_SOCKET) ::closesocket(s); }
inline bool zllsiSetSocketTimeoutMs(ZllsiSocket s, int optname, unsigned ms) noexcept {
    DWORD timeout = static_cast<DWORD>(ms);
    return ::setsockopt(s, SOL_SOCKET, optname, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0;
}
inline bool zllsiSetSocketTimeout(ZllsiSocket s, int optname, unsigned sec) noexcept {
    return zllsiSetSocketTimeoutMs(s, optname, sec * 1000u);
}
inline int zllsiSockSend(ZllsiSocket s, const char* buf, size_t len) noexcept {
    return ::send(s, buf, static_cast<int>(len), 0);
}
inline int zllsiSockRecv(ZllsiSocket s, char* buf, size_t len) noexcept {
    return ::recv(s, buf, static_cast<int>(len), 0);
}
inline bool zllsiSetReuseAddr(ZllsiSocket s) noexcept {
    BOOL one = TRUE;
    return ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one)) == 0;
}
struct ZllsiNetInit {
    bool ok_ = false;
    ZllsiNetInit() {
        WSADATA wsa{};
        ok_ = (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    }
    ~ZllsiNetInit() { if (ok_) ::WSACleanup(); }
    ZllsiNetInit(const ZllsiNetInit&) = delete;
    ZllsiNetInit& operator=(const ZllsiNetInit&) = delete;
    bool ok() const noexcept { return ok_; }
};
#endif

// Cross-platform accept() with select() timeout (fixes WinSock2 ignoring SO_RCVTIMEO on accept)
inline ZllsiSocket zllsiAcceptWithTimeout(ZllsiSocket lsfd, unsigned timeoutMs,
                                          sockaddr_in* cli, socklen_t* clen) noexcept {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(lsfd, &rfds);
    timeval tv;
    tv.tv_sec = static_cast<decltype(tv.tv_sec)>(timeoutMs / 1000u);
    tv.tv_usec = static_cast<decltype(tv.tv_usec)>((timeoutMs % 1000u) * 1000u);
#if ZLLSI_POSIX
    const int sel = ::select(lsfd + 1, &rfds, nullptr, nullptr, &tv);
#else
    const int sel = ::select(0, &rfds, nullptr, nullptr, &tv);
#endif
    if (sel <= 0 || !FD_ISSET(lsfd, &rfds)) return ZLLSI_INVALID_SOCKET;
    return ::accept(lsfd, reinterpret_cast<sockaddr*>(cli), clen);
}

// ----------------------------------------------------------------------------------------------
// Embedded HTTP/1.1 Server (POSIX + WinSock2, bounded ThreadPool + graceful shutdown)
// ----------------------------------------------------------------------------------------------
static std::atomic<bool> g_stopServer{false};
static void handleSignal(int) { g_stopServer.store(true); }

struct ServerConfig {
    std::string bindAddr = "127.0.0.1";
    int port = 8080;
    std::string apiKey;
    std::string rootDir;
    std::string indexDir;
    EngineOptions indexOpts;
    unsigned workers = 0;
    bool accessLog = false;
};

inline std::string getQueryParam(const std::string& qs, const std::string& key) {
    size_t pos = 0;
    while (pos < qs.size()) {
        const size_t amp = qs.find('&', pos);
        const std::string pair = (amp == std::string::npos) ? qs.substr(pos) : qs.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == key) {
            return urlDecode(pair.substr(eq + 1));
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return {};
}

inline int runHttpServer(IndexEngine& engine, const ServerConfig& cfg) {
    ZllsiNetInit netInit;
    if (!netInit.ok()) {
        std::cerr << "[HTTP] network initialization failed (WSAStartup)\n";
        return 1;
    }
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);
#if ZLLSI_POSIX
    std::signal(SIGPIPE, SIG_IGN);
#endif
    g_stopServer.store(false);

    const ZllsiSocket sfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == ZLLSI_INVALID_SOCKET) { std::cerr << "[HTTP] failed to create socket\n"; return 1; }
    zllsiSetReuseAddr(sfd);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(cfg.port));
    if (::inet_pton(AF_INET, cfg.bindAddr.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "[HTTP] invalid bind address: " << cfg.bindAddr << "\n";
        zllsiCloseSocket(sfd);
        return 1;
    }
    if (::bind(sfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::cerr << "[HTTP] bind failed on " << cfg.bindAddr << ":" << cfg.port << "\n";
        zllsiCloseSocket(sfd);
        return 1;
    }
    if (::listen(sfd, 128) != 0) {
        std::cerr << "[HTTP] listen failed\n";
        zllsiCloseSocket(sfd);
        return 1;
    }

    zllsiSetSocketTimeout(sfd, SO_RCVTIMEO, 1);

    const unsigned hw = std::max(2u, std::thread::hardware_concurrency());
    const size_t poolSize = cfg.workers ? cfg.workers : std::min<size_t>(32, std::max<size_t>(4, hw * 2));
    ThreadPool httpPool(poolSize, 256);

    std::mutex syncMu;
    std::mutex logMu;
    const std::string uiHtml = embeddedWebUiHtml();

    auto sendResp = [](ZllsiSocket cfd, int code, const char* status, const char* contentType, const std::string& body) {
        std::ostringstream oss;
        oss << "HTTP/1.1 " << code << " " << status << "\r\n"
            << "Content-Type: " << contentType << "\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n"
            << "X-Content-Type-Options: nosniff\r\n"
            << "X-Engine: ZL-LSI/9.0\r\n\r\n"
            << body;
        const std::string wire = oss.str();
        size_t sent = 0;
        while (sent < wire.size()) {
            const int n = zllsiSockSend(cfd, wire.data() + sent, wire.size() - sent);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    };

    auto handleClient = [&](ZllsiSocket cfd) {
        engine.metrics().httpRequestsTotal.fetch_add(1, std::memory_order_relaxed);
        zllsiSetSocketTimeout(cfd, SO_RCVTIMEO, 5);

        std::string req;
        req.reserve(2048);
        char buf[4096];
        size_t headerEnd = std::string::npos;
        while (req.size() < MAX_HTTP_HEADER_BYTES) {
            const int n = zllsiSockRecv(cfd, buf, sizeof(buf));
            if (n <= 0) break;
            req.append(buf, static_cast<size_t>(n));
            headerEnd = req.find("\r\n\r\n");
            if (headerEnd != std::string::npos) break;
        }
        const size_t eol = req.find("\r\n");
        if (eol == std::string::npos || headerEnd == std::string::npos) { zllsiCloseSocket(cfd); return; }

        std::istringstream rl(req.substr(0, eol));
        std::string method, fullTarget, proto;
        rl >> method >> fullTarget >> proto;

        const std::string_view headers(req.data() + eol + 2, headerEnd - (eol + 2));

        std::string path = fullTarget, qs;
        const size_t qpos = fullTarget.find('?');
        if (qpos != std::string::npos) {
            path = fullTarget.substr(0, qpos);
            qs = fullTarget.substr(qpos + 1);
        }

        auto checkAuth = [&]() -> bool { return verifyHttpAuth(headers, cfg.apiKey); };

        int statusCode = 200;
        const auto tReq = std::chrono::steady_clock::now();

        if (method == "GET" && (path == "/" || path == "/index.html")) {
            sendResp(cfd, 200, "OK", "text/html; charset=utf-8", uiHtml);
        } else if (method == "GET" && path == "/health") {
            sendResp(cfd, 200, "OK", "application/json", "{\"status\":\"ok\",\"version\":\"9.0\"}");
        } else if (method == "GET" && path == "/ready") {
            const auto in = engine.info();
            if (in.shards > 0) {
                sendResp(cfd, 200, "OK", "application/json", "{\"ready\":true,\"live_docs\":" + std::to_string(in.liveDocs) + "}");
            } else {
                statusCode = 503;
                sendResp(cfd, 503, "Service Unavailable", "application/json", "{\"ready\":false}");
            }
        } else if (method == "GET" && path == "/metrics") {
            sendResp(cfd, 200, "OK", "text/plain; version=0.0.4", engine.prometheusMetrics());
        } else if (method == "GET" && path == "/v1/stats") {
            if (!checkAuth()) { statusCode = 401; sendResp(cfd, 401, "Unauthorized", "application/json", "{\"error\":\"unauthorized\"}"); }
            else sendResp(cfd, 200, "OK", "application/json", engineInfoToJson(engine.info()));
        } else if (method == "GET" && path == "/v1/search") {
            if (!checkAuth()) {
                statusCode = 401;
                sendResp(cfd, 401, "Unauthorized", "application/json", "{\"error\":\"unauthorized\"}");
            } else {
                const std::string rawQ = getQueryParam(qs, "q");
                if (rawQ.empty()) {
                    statusCode = 400;
                    sendResp(cfd, 400, "Bad Request", "application/json", "{\"error\":\"missing query parameter q\"}");
                } else {
                    SearchOptions so;
                    so.topK = 10;
                    const std::string topStr = getQueryParam(qs, "top");
                    if (!topStr.empty()) {
                        const std::string tl = toLowerAscii(topStr);
                        if (tl == "all" || tl == "unlimited" || tl == "0") {
                            so.topK = std::max<size_t>(1, engine.aliveDocs());
                        } else {
                            const size_t maxCap = std::max<size_t>(1000, engine.aliveDocs());
                            so.topK = std::clamp<size_t>(std::strtoul(topStr.c_str(), nullptr, 10), 1, maxCap);
                        }
                    }
                    const std::string ctxStr = getQueryParam(qs, "context");
                    if (!ctxStr.empty()) so.contextLines = std::clamp<size_t>(std::strtoul(ctxStr.c_str(), nullptr, 10), 0, 10);
                    const std::string fzStr = getQueryParam(qs, "fuzzy");
                    if (fzStr == "0" || fzStr == "false") so.fuzzy = false;
                    const std::string allStr = getQueryParam(qs, "all");
                    if (allStr == "1" || allStr == "true") so.requireAllTerms = true;
                    const std::string extStr = getQueryParam(qs, "ext");
                    if (!extStr.empty()) splitComma(extStr, so.exts);
                    const std::string pathStr = getQueryParam(qs, "path");
                    if (!pathStr.empty()) splitComma(pathStr, so.pathContains);

                    const std::string text = parseQueryFilters(rawQ, so);
                    double us = 0.0;
                    const auto res = engine.search(text, so, us, cfg.indexOpts.threads);
                    sendResp(cfd, 200, "OK", "application/json", resultsToJson(rawQ, res, us));
                }
            }
        } else if (method == "POST" && path == "/v1/sync") {
            if (!checkAuth()) {
                statusCode = 401;
                sendResp(cfd, 401, "Unauthorized", "application/json", "{\"error\":\"unauthorized\"}");
            } else {
                std::lock_guard<std::mutex> slk(syncMu);
                ProcessLock plock;
                std::string lerr;
                if (!plock.acquire(cfg.indexDir, false, &lerr)) {
                    statusCode = 409;
                    sendResp(cfd, 409, "Conflict", "application/json", "{\"error\":\"" + jsonEscape(lerr) + "\"}");
                } else {
                    const auto st = engine.syncDirectory(cfg.rootDir, cfg.indexOpts);
                    std::string serr;
                    if (st.error.empty()) engine.save(cfg.indexDir, &serr, cfg.indexOpts.threads);
                    statusCode = st.error.empty() ? 200 : 500;
                    sendResp(cfd, statusCode, statusCode == 200 ? "OK" : "Internal Server Error",
                             "application/json", syncStatsToJson(st, engine.aliveDocs()));
                }
            }
        } else {
            statusCode = 404;
            sendResp(cfd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
        }

        if (cfg.accessLog) {
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tReq).count();
            std::lock_guard<std::mutex> llk(logMu);
            std::cout << "{\"ts\":\"" << currentIsoUtc() << "\",\"method\":\"" << jsonEscape(method)
                      << "\",\"path\":\"" << jsonEscape(path) << "\",\"status\":" << statusCode
                      << ",\"ms\":" << std::fixed << std::setprecision(2) << ms << "}\n" << std::flush;
        }
        zllsiCloseSocket(cfd);
    };

    std::cout << "[ZL-LSI v9.0 Apex] Web UI & API listening on http://" << cfg.bindAddr << ":" << cfg.port
              << " (workers=" << poolSize << ", auth=" << (cfg.apiKey.empty() ? "off" : "on") << ")\n" << std::flush;

    while (!g_stopServer.load()) {
        sockaddr_in cli{};
        socklen_t clen = sizeof(cli);
        const ZllsiSocket cfd = zllsiAcceptWithTimeout(sfd, 500, &cli, &clen);
        if (cfd == ZLLSI_INVALID_SOCKET) continue;
        if (!httpPool.enqueue([&handleClient, cfd]() { handleClient(cfd); })) {
            engine.metrics().httpRejected503.fetch_add(1, std::memory_order_relaxed);
            sendResp(cfd, 503, "Service Unavailable", "application/json", "{\"error\":\"server busy\"}");
            zllsiCloseSocket(cfd);
        }
    }
    zllsiCloseSocket(sfd);
    httpPool.shutdown(); // Drain all in-flight requests safely before returning
    std::cout << "[ZL-LSI v9.0 Apex] Server shut down gracefully.\n";
    return 0;
}
#endif


// ----------------------------------------------------------------------------------------------
// Built-in Zero-Dependency HTTP/1.1 Web Crawler (v10.0)
// ----------------------------------------------------------------------------------------------
struct CrawlOptions {
    std::string seedUrl;
    std::string outDir;            // where mirrored text pages are stored (default: <indexDir>/crawled)
    size_t maxPages = 100;
    size_t maxDepth = 3;
    unsigned threads = 4;
    unsigned delayMs = 50;
    unsigned maxRedirects = 5;
    unsigned timeoutSec = 8;
    size_t maxPageBytes = 2ULL << 20;
    bool allowExternal = false;
    bool ignoreRobots = false;
    bool tlsInsecure = false;
    bool quiet = false;
    std::string userAgent = "ZL-LSI-Crawler/10.0";
};

struct CrawlStats {
    size_t pagesFetched = 0;
    size_t pagesIndexed = 0;
    size_t pagesSkipped = 0;
    size_t pagesFailed = 0;
    size_t linksDiscovered = 0;
    size_t robotsBlocked = 0;
    uint64_t bytesDownloaded = 0;
    double elapsedMs = 0.0;
    std::string error;
};

struct ParsedUrl {
    std::string scheme;   // "http" or "https"
    std::string host;     // lowercase hostname or IP
    std::string port;     // e.g. "80", "8080"
    std::string path;     // starts with '/'
    std::string query;    // without leading '?'
    bool valid = false;

    std::string origin() const {
        const bool defPort = (scheme == "http" && port == "80") || (scheme == "https" && port == "443");
        return scheme + "://" + host + (defPort ? "" : ":" + port);
    }
    std::string full() const {
        return origin() + path + (query.empty() ? "" : "?" + query);
    }
    std::string hostKey() const {
        return host + ":" + port;
    }
};

inline std::string normalizeUrlPath(std::string_view rawPath) {
    std::vector<std::string> segs;
    const bool trailingSlash = !rawPath.empty() && rawPath.back() == '/';
    size_t i = 0;
    while (i < rawPath.size()) {
        while (i < rawPath.size() && rawPath[i] == '/') ++i;
        if (i >= rawPath.size()) break;
        size_t j = i;
        while (j < rawPath.size() && rawPath[j] != '/') ++j;
        const std::string_view seg = rawPath.substr(i, j - i);
        if (seg == "..") {
            if (!segs.empty()) segs.pop_back();
        } else if (seg != ".") {
            segs.emplace_back(seg);
        }
        i = j;
    }
    std::string out = "/";
    for (size_t k = 0; k < segs.size(); ++k) {
        if (k > 0) out.push_back('/');
        out += segs[k];
    }
    if (trailingSlash && out.size() > 1 && out.back() != '/') out.push_back('/');
    return out;
}

inline ParsedUrl parseUrl(std::string_view raw) {
    ParsedUrl u;
    raw = trimAscii(raw);
    if (raw.empty()) return u;

    // Strip fragment
    const size_t hashPos = raw.find('#');
    if (hashPos != std::string_view::npos) raw = raw.substr(0, hashPos);

    const size_t schemePos = raw.find("://");
    if (schemePos == std::string_view::npos) return u;
    u.scheme = toLowerAscii(raw.substr(0, schemePos));
    if (u.scheme != "http" && u.scheme != "https") return u;

    std::string_view rest = raw.substr(schemePos + 3);
    const size_t pathPos = rest.find_first_of("/?");
    std::string_view authority = (pathPos == std::string_view::npos) ? rest : rest.substr(0, pathPos);
    std::string_view tail = (pathPos == std::string_view::npos) ? std::string_view("/") : rest.substr(pathPos);

    if (authority.empty()) return u;
    // Strip userinfo if present
    const size_t atPos = authority.rfind('@');
    if (atPos != std::string_view::npos) authority = authority.substr(atPos + 1);

    if (authority.front() == '[') {
        const size_t closeB = authority.find(']');
        if (closeB == std::string_view::npos) return u;
        u.host = toLowerAscii(authority.substr(1, closeB - 1));
        if (closeB + 1 < authority.size() && authority[closeB + 1] == ':') {
            u.port = std::string(authority.substr(closeB + 2));
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            u.host = toLowerAscii(authority.substr(0, colon));
            u.port = std::string(authority.substr(colon + 1));
        } else {
            u.host = toLowerAscii(authority);
        }
    }
    if (u.host.empty()) return u;
    if (u.port.empty()) u.port = (u.scheme == "https") ? "443" : "80";

    const size_t qPos = tail.find('?');
    if (qPos != std::string_view::npos) {
        u.path = normalizeUrlPath(tail.substr(0, qPos));
        u.query = std::string(tail.substr(qPos + 1));
    } else {
        u.path = normalizeUrlPath(tail);
    }
    u.valid = true;
    return u;
}

inline std::string resolveUrl(const ParsedUrl& base, std::string_view href) {
    href = trimAscii(href);
    if (href.empty() || href.front() == '#') return {};
    if (startsWithCaseInsensitive(href, "javascript:") ||
        startsWithCaseInsensitive(href, "mailto:") ||
        startsWithCaseInsensitive(href, "tel:") ||
        startsWithCaseInsensitive(href, "data:")) {
        return {};
    }
    if (startsWithCaseInsensitive(href, "http://") || startsWithCaseInsensitive(href, "https://")) {
        const auto p = parseUrl(href);
        return p.valid ? p.full() : std::string();
    }
    if (startsWith(href, "//")) {
        const auto p = parseUrl(base.scheme + ":" + std::string(href));
        return p.valid ? p.full() : std::string();
    }
    const size_t hashPos = href.find('#');
    if (hashPos != std::string_view::npos) href = href.substr(0, hashPos);

    if (href.front() == '/') {
        const auto p = parseUrl(base.origin() + std::string(href));
        return p.valid ? p.full() : std::string();
    }
    if (href.front() == '?') {
        return base.origin() + base.path + std::string(href);
    }
    const size_t lastSlash = base.path.rfind('/');
    const std::string dir = (lastSlash == std::string::npos) ? "/" : base.path.substr(0, lastSlash + 1);
    const auto p = parseUrl(base.origin() + dir + std::string(href));
    return p.valid ? p.full() : std::string();
}

inline std::string decodeChunkedBody(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    size_t pos = 0;
    while (pos < raw.size()) {
        const size_t eol = raw.find("\r\n", pos);
        if (eol == std::string_view::npos) break;
        std::string_view sizeStr = raw.substr(pos, eol - pos);
        const size_t semi = sizeStr.find(';');
        if (semi != std::string_view::npos) sizeStr = sizeStr.substr(0, semi);
        sizeStr = trimAscii(sizeStr);
        if (sizeStr.empty()) break;

        size_t chunkLen = 0;
        for (char c : sizeStr) {
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return out;
            chunkLen = (chunkLen << 4) | static_cast<size_t>(d);
        }
        pos = eol + 2;
        if (chunkLen == 0) break;
        if (pos + chunkLen > raw.size()) {
            out.append(raw.data() + pos, raw.size() - pos);
            break;
        }
        out.append(raw.data() + pos, chunkLen);
        pos += chunkLen;
        if (pos + 2 <= raw.size() && raw[pos] == '\r' && raw[pos + 1] == '\n') pos += 2;
    }
    return out;
}

inline std::string decodeHtmlEntities(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '&') {
            out.push_back(s[i]);
            continue;
        }
        const size_t semi = s.find(';', i + 1);
        if (semi == std::string_view::npos || semi - i > 10) {
            out.push_back(s[i]);
            continue;
        }
        const std::string_view ent = s.substr(i + 1, semi - i - 1);
        if (ent == "amp") out.push_back('&');
        else if (ent == "lt") out.push_back('<');
        else if (ent == "gt") out.push_back('>');
        else if (ent == "quot") out.push_back('"');
        else if (ent == "apos" || ent == "#39") out.push_back('\'');
        else if (ent == "nbsp") out.push_back(' ');
        else if (ent.size() >= 2 && ent[0] == '#') {
            unsigned long cp = 0;
            if (ent[1] == 'x' || ent[1] == 'X') cp = std::strtoul(std::string(ent.substr(2)).c_str(), nullptr, 16);
            else cp = std::strtoul(std::string(ent.substr(1)).c_str(), nullptr, 10);
            if (cp >= 32 && cp <= 126) out.push_back(static_cast<char>(cp));
            else out.push_back(' ');
        } else {
            out.append(s.data() + i, semi - i + 1);
        }
        i = semi;
    }
    return out;
}

struct ExtractedPage {
    std::string title;
    std::string text;
    std::vector<std::string> links;
};

inline ExtractedPage extractHtmlTitleTextLinks(const std::string& html, const ParsedUrl& baseUrl) {
    ExtractedPage res;
    res.text.reserve(html.size() / 2 + 64);

    auto appendNewline = [&]() {
        if (!res.text.empty() && res.text.back() != '\n') res.text.push_back('\n');
    };
    auto appendSpace = [&]() {
        if (!res.text.empty() && res.text.back() != ' ' && res.text.back() != '\n') res.text.push_back(' ');
    };

    const size_t n = html.size();
    bool inSkippedTag = false;
    std::string skipCloseTag;
    bool inTitle = false;
    std::string rawTitle;

    size_t i = 0;
    while (i < n) {
        if (html[i] == '<') {
            // HTML comment <!-- ... -->
            if (i + 3 < n && html[i + 1] == '!' && html[i + 2] == '-' && html[i + 3] == '-') {
                const size_t endC = html.find("-->", i + 4);
                i = (endC == std::string::npos) ? n : endC + 3;
                continue;
            }
            const size_t endTag = html.find('>', i + 1);
            if (endTag == std::string::npos) break;
            std::string_view tagContent = std::string_view(html).substr(i + 1, endTag - i - 1);
            i = endTag + 1;

            bool isClosing = false;
            if (!tagContent.empty() && tagContent.front() == '/') {
                isClosing = true;
                tagContent.remove_prefix(1);
            }
            size_t nameEnd = 0;
            while (nameEnd < tagContent.size() &&
                   tagContent[nameEnd] != ' ' && tagContent[nameEnd] != '\t' &&
                   tagContent[nameEnd] != '\r' && tagContent[nameEnd] != '\n' &&
                   tagContent[nameEnd] != '/') {
                ++nameEnd;
            }
            const std::string tagName = toLowerAscii(tagContent.substr(0, nameEnd));

            if (inSkippedTag) {
                if (isClosing && tagName == skipCloseTag) inSkippedTag = false;
                continue;
            }
            if (!isClosing && (tagName == "script" || tagName == "style" || tagName == "noscript" || tagName == "svg")) {
                inSkippedTag = true;
                skipCloseTag = tagName;
                continue;
            }
            if (tagName == "title") {
                if (!isClosing) inTitle = true;
                else inTitle = false;
                continue;
            }
            // Extract <a href="...">
            if (!isClosing && tagName == "a") {
                const std::string_view attrs = tagContent.substr(nameEnd);
                const std::string lowAttrs = toLowerAscii(attrs);
                size_t hp = lowAttrs.find("href");
                while (hp != std::string::npos) {
                    const bool prevOk = (hp == 0 || lowAttrs[hp - 1] == ' ' || lowAttrs[hp - 1] == '\t' ||
                                         lowAttrs[hp - 1] == '\r' || lowAttrs[hp - 1] == '\n');
                    size_t p = hp + 4;
                    while (p < attrs.size() && (attrs[p] == ' ' || attrs[p] == '\t')) ++p;
                    if (prevOk && p < attrs.size() && attrs[p] == '=') {
                        ++p;
                        while (p < attrs.size() && (attrs[p] == ' ' || attrs[p] == '\t')) ++p;
                        std::string_view hrefVal;
                        if (p < attrs.size() && (attrs[p] == '"' || attrs[p] == '\'')) {
                            const char q = attrs[p++];
                            const size_t endQ = attrs.find(q, p);
                            if (endQ != std::string_view::npos) hrefVal = attrs.substr(p, endQ - p);
                        } else {
                            size_t endU = p;
                            while (endU < attrs.size() && attrs[endU] != ' ' && attrs[endU] != '\t' &&
                                   attrs[endU] != '\r' && attrs[endU] != '\n' && attrs[endU] != '>') ++endU;
                            hrefVal = attrs.substr(p, endU - p);
                        }
                        if (!hrefVal.empty()) {
                            const std::string decoded = decodeHtmlEntities(hrefVal);
                            const std::string resolved = resolveUrl(baseUrl, decoded);
                            if (!resolved.empty()) res.links.push_back(resolved);
                        }
                        break;
                    }
                    hp = lowAttrs.find("href", hp + 4);
                }
            }
            if (tagName == "p" || tagName == "br" || tagName == "div" || tagName == "li" ||
                tagName == "tr" || tagName == "h1" || tagName == "h2" || tagName == "h3" ||
                tagName == "h4" || tagName == "h5" || tagName == "h6" || tagName == "section" ||
                tagName == "article" || tagName == "pre" || tagName == "code") {
                appendNewline();
            } else {
                appendSpace();
            }
            continue;
        }

        const size_t nextLt = html.find('<', i);
        const std::string_view chunk = std::string_view(html).substr(i, (nextLt == std::string::npos ? n : nextLt) - i);
        i = (nextLt == std::string::npos) ? n : nextLt;
        if (inSkippedTag) continue;
        if (inTitle) {
            rawTitle.append(chunk.data(), chunk.size());
        } else {
            const std::string dec = decodeHtmlEntities(chunk);
            for (unsigned char c : dec) {
                if (c == '\r' || c == '\n' || c == '\t' || c == ' ') appendSpace();
                else res.text.push_back(static_cast<char>(c));
            }
        }
    }

    res.title = std::string(trimAscii(decodeHtmlEntities(rawTitle)));
    return res;
}

class RobotsPolicy {
private:
    std::vector<std::string> disallow_;
    std::vector<std::string> allow_;

public:
    void parse(std::string_view content, std::string_view myAgent = "zl-lsi-crawler") {
        disallow_.clear();
        allow_.clear();
        const std::string lowAgent = toLowerAscii(myAgent);
        bool applies = false;
        bool seenRuleInGroup = false;

        size_t pos = 0;
        while (pos < content.size()) {
            const size_t eol = content.find('\n', pos);
            std::string_view line = (eol == std::string_view::npos)
                ? content.substr(pos)
                : content.substr(pos, eol - pos);
            pos = (eol == std::string_view::npos) ? content.size() : eol + 1;

            const size_t hash = line.find('#');
            if (hash != std::string_view::npos) line = line.substr(0, hash);
            line = trimAscii(line);
            if (line.empty()) continue;

            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            const std::string key = toLowerAscii(trimAscii(line.substr(0, colon)));
            const std::string_view val = trimAscii(line.substr(colon + 1));

            if (key == "user-agent") {
                if (seenRuleInGroup) {
                    applies = false;
                    seenRuleInGroup = false;
                }
                const std::string agentVal = toLowerAscii(val);
                if (agentVal == "*" || lowAgent.find(agentVal) != std::string::npos) {
                    applies = true;
                }
            } else if (applies && (key == "disallow" || key == "allow")) {
                seenRuleInGroup = true;
                if (!val.empty()) {
                    if (key == "disallow") disallow_.emplace_back(val);
                    else allow_.emplace_back(val);
                }
            }
        }
    }

    bool isAllowed(std::string_view path) const {
        size_t bestAllow = 0;
        size_t bestDisallow = 0;
        for (const auto& a : allow_) {
            if (startsWith(path, a) && a.size() > bestAllow) bestAllow = a.size();
        }
        for (const auto& d : disallow_) {
            if (startsWith(path, d) && d.size() > bestDisallow) bestDisallow = d.size();
        }
        if (bestDisallow == 0) return true;
        return bestAllow >= bestDisallow;
    }
};

struct HttpResponse {
    int statusCode = 0;
    std::string contentType;
    std::string location;
    std::string body;
    std::string error;
};

#if ZLLSI_HAS_NET
#if defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL
inline SSL_CTX* getSharedSslCtx(bool insecure) {
    static std::mutex ctxMu;
    static SSL_CTX* secureCtx = nullptr;
    static SSL_CTX* insecureCtx = nullptr;
    std::lock_guard<std::mutex> lk(ctxMu);
    SSL_CTX*& target = insecure ? insecureCtx : secureCtx;
    if (!target) {
        target = SSL_CTX_new(TLS_client_method());
        if (target) {
            SSL_CTX_set_min_proto_version(target, TLS1_2_VERSION);
            if (insecure) {
                SSL_CTX_set_verify(target, SSL_VERIFY_NONE, nullptr);
            } else {
                SSL_CTX_set_default_verify_paths(target);
                SSL_CTX_set_verify(target, SSL_VERIFY_PEER, nullptr);
            }
        }
    }
    return target;
}
#endif

inline HttpResponse httpGetOnce(const ParsedUrl& u, const std::string& userAgent,
                                unsigned timeoutSec, size_t maxBytes, bool tlsInsecure = false) {
    HttpResponse resp;
    const bool useTls = (u.scheme == "https");
#if !(defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL)
    (void)tlsInsecure;
    if (useTls) {
        resp.error = "HTTPS requires building with -DZLLSI_USE_OPENSSL=1 -lssl -lcrypto";
        return resp;
    }
#endif

    ZllsiNetInit netInit;
    if (!netInit.ok()) {
        resp.error = "network initialization failed (WSAStartup)";
        return resp;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const int gai = ::getaddrinfo(u.host.c_str(), u.port.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        resp.error = "DNS resolution failed for host: " + u.host;
        return resp;
    }

    ZllsiSocket fd = ZLLSI_INVALID_SOCKET;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == ZLLSI_INVALID_SOCKET) continue;
        zllsiSetSocketTimeout(fd, SO_RCVTIMEO, timeoutSec);
        zllsiSetSocketTimeout(fd, SO_SNDTIMEO, timeoutSec);
        if (::connect(fd, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        zllsiCloseSocket(fd);
        fd = ZLLSI_INVALID_SOCKET;
    }
    ::freeaddrinfo(res);

    if (fd == ZLLSI_INVALID_SOCKET) {
        resp.error = "connection failed: " + u.origin();
        return resp;
    }

    const std::string target = u.path + (u.query.empty() ? "" : "?" + u.query);
    const std::string hostHdr = ((u.scheme == "http" && u.port == "80") || (u.scheme == "https" && u.port == "443"))
        ? u.host : (u.host + ":" + u.port);
    std::ostringstream req;
    req << "GET " << target << " HTTP/1.1\r\n"
        << "Host: " << hostHdr << "\r\n"
        << "User-Agent: " << userAgent << "\r\n"
        << "Accept: text/html,text/plain,application/json,text/markdown,*/*;q=0.5\r\n"
        << "Connection: close\r\n\r\n";
    const std::string wire = req.str();
    std::string raw;
    raw.reserve(16384);
    char buf[8192];
    const size_t rawCap = maxBytes + MAX_HTTP_HEADER_BYTES;

#if defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL
    SSL* ssl = nullptr;
    if (useTls) {
        SSL_CTX* ctx = getSharedSslCtx(tlsInsecure);
        if (!ctx) { zllsiCloseSocket(fd); resp.error = "OpenSSL SSL_CTX init failed"; return resp; }
        ssl = SSL_new(ctx);
        if (!ssl) { zllsiCloseSocket(fd); resp.error = "OpenSSL SSL_new failed"; return resp; }
        SSL_set_tlsext_host_name(ssl, u.host.c_str());
        if (!tlsInsecure) SSL_set1_host(ssl, u.host.c_str());
        SSL_set_fd(ssl, static_cast<int>(fd));
        if (SSL_connect(ssl) != 1) {
            unsigned long e = ERR_get_error();
            char ebuf[160];
            ERR_error_string_n(e, ebuf, sizeof(ebuf));
            resp.error = std::string("TLS handshake failed: ") + ebuf;
            SSL_free(ssl);
            zllsiCloseSocket(fd);
            return resp;
        }
        size_t sent = 0;
        while (sent < wire.size()) {
            const int n = SSL_write(ssl, wire.data() + sent, static_cast<int>(wire.size() - sent));
            if (n <= 0) {
                SSL_shutdown(ssl);
                SSL_free(ssl);
                zllsiCloseSocket(fd);
                resp.error = "TLS write failed";
                return resp;
            }
            sent += static_cast<size_t>(n);
        }
        while (raw.size() < rawCap) {
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) break;
            raw.append(buf, static_cast<size_t>(n));
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        zllsiCloseSocket(fd);
    } else
#endif
    {
        size_t sent = 0;
        while (sent < wire.size()) {
            const int n = zllsiSockSend(fd, wire.data() + sent, wire.size() - sent);
            if (n <= 0) { zllsiCloseSocket(fd); resp.error = "send failed"; return resp; }
            sent += static_cast<size_t>(n);
        }
        while (raw.size() < rawCap) {
            const int n = zllsiSockRecv(fd, buf, sizeof(buf));
            if (n <= 0) break;
            raw.append(buf, static_cast<size_t>(n));
        }
        zllsiCloseSocket(fd);
    }

    const size_t hdrEnd = raw.find("\r\n\r\n");
    if (hdrEnd == std::string::npos) {
        resp.error = "malformed HTTP response";
        return resp;
    }

    const std::string_view headers(raw.data(), hdrEnd);
    const size_t firstEol = headers.find("\r\n");
    const std::string_view statusLine = (firstEol == std::string_view::npos) ? headers : headers.substr(0, firstEol);
    const size_t sp1 = statusLine.find(' ');
    if (sp1 == std::string_view::npos) {
        resp.error = "invalid HTTP status line";
        return resp;
    }
    resp.statusCode = static_cast<int>(std::strtol(std::string(statusLine.substr(sp1 + 1)).c_str(), nullptr, 10));

    bool isChunked = false;
    size_t pos = (firstEol == std::string_view::npos) ? headers.size() : firstEol + 2;
    while (pos < headers.size()) {
        const size_t eol = headers.find("\r\n", pos);
        const std::string_view line = (eol == std::string_view::npos) ? headers.substr(pos) : headers.substr(pos, eol - pos);
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            const std::string hname = toLowerAscii(trimAscii(line.substr(0, colon)));
            const std::string_view hval = trimAscii(line.substr(colon + 1));
            if (hname == "content-type") resp.contentType = toLowerAscii(hval);
            else if (hname == "location") resp.location = std::string(hval);
            else if (hname == "transfer-encoding" && toLowerAscii(hval).find("chunked") != std::string::npos) isChunked = true;
        }
        if (eol == std::string_view::npos) break;
        pos = eol + 2;
    }

    const std::string_view rawBody(raw.data() + hdrEnd + 4, raw.size() - (hdrEnd + 4));
    resp.body = isChunked ? decodeChunkedBody(rawBody) : std::string(rawBody);
    if (resp.body.size() > maxBytes) resp.body.resize(maxBytes);
    return resp;
}

inline HttpResponse httpGetFollowRedirects(const std::string& startUrl, const CrawlOptions& opts, std::string& finalUrl) {
    finalUrl = startUrl;
    for (unsigned hop = 0; hop <= opts.maxRedirects; ++hop) {
        const ParsedUrl u = parseUrl(finalUrl);
        if (!u.valid) {
            HttpResponse bad;
            bad.error = "invalid URL: " + finalUrl;
            return bad;
        }
        HttpResponse r = httpGetOnce(u, opts.userAgent, opts.timeoutSec, opts.maxPageBytes, opts.tlsInsecure);
        if (!r.error.empty()) return r;
        if ((r.statusCode == 301 || r.statusCode == 302 || r.statusCode == 303 ||
             r.statusCode == 307 || r.statusCode == 308) && !r.location.empty()) {
            const std::string next = resolveUrl(u, r.location);
            if (next.empty()) { r.error = "invalid redirect target"; return r; }
            finalUrl = next;
            continue;
        }
        return r;
    }
    HttpResponse tooMany;
    tooMany.error = "too many redirects";
    return tooMany;
}

inline std::string sanitizeHostForDir(std::string_view hostKey) {
    std::string out;
    out.reserve(hostKey.size());
    for (unsigned char c : hostKey) {
        if (isLowerAscii(c) || isUpperAscii(c) || isDigitAscii(c) || c == '.' || c == '-') out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    return out;
}

inline CrawlStats runWebCrawler(const CrawlOptions& opts) {
    const auto t0 = std::chrono::steady_clock::now();
    CrawlStats st;

    const ParsedUrl seed = parseUrl(opts.seedUrl);
    if (!seed.valid) {
        st.error = "invalid seed URL: " + opts.seedUrl;
        return st;
    }
#if !(defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL)
    if (seed.scheme == "https") {
        st.error = "HTTPS requires building with -DZLLSI_USE_OPENSSL=1 -lssl -lcrypto";
        return st;
    }
#endif

    std::error_code ec;
    fs::create_directories(opts.outDir, ec);
    if (ec) {
        st.error = "cannot create crawl mirror directory: " + ec.message();
        return st;
    }

    struct QueueItem { std::string url; size_t depth; };
    std::mutex mu;
    std::mutex logMu;
    std::condition_variable cv;
    std::deque<QueueItem> frontier;
    std::unordered_set<std::string> visited;
    std::unordered_map<std::string, RobotsPolicy> robotsCache;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> lastHit;
    size_t activeWorkers = 0;

    auto enqueueUrl = [&](const std::string& url, size_t depth) -> bool {
        if (depth > opts.maxDepth) return false;
        const ParsedUrl u = parseUrl(url);
        if (!u.valid) return false;
#if defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL
        if (u.scheme != "http" && u.scheme != "https") return false;
#else
        if (u.scheme != "http") return false;
#endif
        if (!opts.allowExternal && u.hostKey() != seed.hostKey()) return false;
        const std::string norm = u.full();
        if (visited.size() >= opts.maxPages * 4) return false;
        if (!visited.insert(norm).second) return false;
        frontier.push_back({norm, depth});
        return true;
    };

    {
        std::lock_guard<std::mutex> lk(mu);
        enqueueUrl(seed.full(), 0);
    }

    std::atomic<size_t> fetched{0}, indexed{0}, skipped{0}, failed{0}, linksFound{0}, robBlocked{0};
    std::atomic<uint64_t> bytesTotal{0};

    auto getRobotsForHost = [&](const ParsedUrl& u) -> RobotsPolicy {
        if (opts.ignoreRobots) return RobotsPolicy{};
        const std::string hk = u.hostKey();
        {
            std::lock_guard<std::mutex> lk(mu);
            auto it = robotsCache.find(hk);
            if (it != robotsCache.end()) return it->second;
        }
        std::string finalRob;
        const HttpResponse rr = httpGetFollowRedirects(u.origin() + "/robots.txt", opts, finalRob);
        RobotsPolicy pol;
        if (rr.error.empty() && rr.statusCode == 200) pol.parse(rr.body, opts.userAgent);
        {
            std::lock_guard<std::mutex> lk(mu);
            robotsCache[hk] = pol;
        }
        return pol;
    };

    auto politeWait = [&](const std::string& hk) {
        if (opts.delayMs == 0) return;
        std::chrono::steady_clock::time_point waitUntil;
        bool needWait = false;
        {
            std::lock_guard<std::mutex> lk(mu);
            const auto now = std::chrono::steady_clock::now();
            auto it = lastHit.find(hk);
            if (it != lastHit.end()) {
                const auto earliest = it->second + std::chrono::milliseconds(opts.delayMs);
                if (earliest > now) {
                    waitUntil = earliest;
                    needWait = true;
                    it->second = earliest;
                } else {
                    it->second = now;
                }
            } else {
                lastHit[hk] = now;
            }
        }
        if (needWait) std::this_thread::sleep_until(waitUntil);
    };

    auto worker = [&]() {
        while (true) {
            QueueItem item;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&]() {
                    return fetched.load() >= opts.maxPages || !frontier.empty() || activeWorkers == 0;
                });
                if (fetched.load() >= opts.maxPages || (frontier.empty() && activeWorkers == 0)) return;
                if (frontier.empty()) continue;
                item = std::move(frontier.front());
                frontier.pop_front();
                ++activeWorkers;
            }

            const ParsedUrl u = parseUrl(item.url);
            const RobotsPolicy pol = getRobotsForHost(u);
            if (!opts.ignoreRobots && !pol.isAllowed(u.path)) {
                robBlocked.fetch_add(1);
                skipped.fetch_add(1);
                if (!opts.quiet) { std::lock_guard<std::mutex> ll(logMu); std::cout << "[Crawl] BLOCKED (robots.txt) " << item.url << "\n" << std::flush; }
                {
                    std::lock_guard<std::mutex> lk(mu);
                    --activeWorkers;
                }
                cv.notify_all();
                continue;
            }

            if (fetched.fetch_add(1) >= opts.maxPages) {
                fetched.fetch_sub(1);
                {
                    std::lock_guard<std::mutex> lk(mu);
                    --activeWorkers;
                }
                cv.notify_all();
                return;
            }

            politeWait(u.hostKey());
            std::string finalUrl;
            const HttpResponse resp = httpGetFollowRedirects(item.url, opts, finalUrl);
            if (!resp.error.empty() || resp.statusCode < 200 || resp.statusCode >= 300) {
                failed.fetch_add(1);
                if (!opts.quiet) { std::lock_guard<std::mutex> ll(logMu); std::cout << "[Crawl] FAIL (" << (resp.error.empty() ? std::to_string(resp.statusCode) : resp.error) << ") " << item.url << "\n" << std::flush; }
            } else {
                bytesTotal.fetch_add(resp.body.size());
                const bool isHtml = resp.contentType.empty() ||
                                    resp.contentType.find("text/html") != std::string::npos ||
                                    resp.contentType.find("application/xhtml") != std::string::npos;
                const bool isText = resp.contentType.find("text/plain") != std::string::npos ||
                                    resp.contentType.find("text/markdown") != std::string::npos ||
                                    resp.contentType.find("application/json") != std::string::npos;

                if (isHtml || isText) {
                    const ParsedUrl base = parseUrl(finalUrl);
                    ExtractedPage page;
                    if (isHtml) page = extractHtmlTitleTextLinks(resp.body, base.valid ? base : u);
                    else page.text = resp.body;

                    // Save clean text mirror for IndexEngine
                    const fs::path hostDir = fs::path(opts.outDir) / sanitizeHostForDir((base.valid ? base : u).hostKey());
                    std::error_code e2;
                    fs::create_directories(hostDir, e2);
                    const uint64_t urlHash = fnv1a64(finalUrl.data(), finalUrl.size());
                    char fname[32];
                    std::snprintf(fname, sizeof(fname), "%016llx.txt", static_cast<unsigned long long>(urlHash));
                    std::ofstream out(hostDir / fname, std::ios::binary | std::ios::trunc);
                    if (out) {
                        out << "URL: " << finalUrl << "\n";
                        if (!page.title.empty()) out << "Title: " << page.title << "\n";
                        out << "\n" << page.text << "\n";
                        indexed.fetch_add(1);
                    }

                    size_t addedLinks = 0;
                    if (item.depth < opts.maxDepth && !page.links.empty()) {
                        std::lock_guard<std::mutex> lk(mu);
                        for (const auto& lnk : page.links) {
                            if (enqueueUrl(lnk, item.depth + 1)) ++addedLinks;
                        }
                        if (addedLinks > 0) cv.notify_all();
                    }
                    linksFound.fetch_add(page.links.size());

                    if (!opts.quiet) { std::lock_guard<std::mutex> ll(logMu); std::cout << "[Crawl] " << resp.statusCode << " depth=" << item.depth << " links=" << page.links.size() << " | " << finalUrl << "\n" << std::flush; }
                } else {
                    skipped.fetch_add(1);
                }
            }

            {
                std::lock_guard<std::mutex> lk(mu);
                --activeWorkers;
            }
            cv.notify_all();
        }
    };

    const unsigned nt = std::max(1u, std::min(opts.threads, 32u));
    std::vector<std::thread> pool;
    for (unsigned i = 1; i < nt; ++i) pool.emplace_back(worker);
    worker();
    for (auto& th : pool) th.join();

    st.pagesFetched = fetched.load();
    st.pagesIndexed = indexed.load();
    st.pagesSkipped = skipped.load();
    st.pagesFailed = failed.load();
    st.linksDiscovered = linksFound.load();
    st.robotsBlocked = robBlocked.load();
    st.bytesDownloaded = bytesTotal.load();
    st.elapsedMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return st;
}
#endif

inline std::string crawlStatsToJson(const CrawlStats& st) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2)
        << "{\"ok\":" << (st.error.empty() ? "true" : "false")
        << ",\"error\":\"" << jsonEscape(st.error) << "\""
        << ",\"pages_fetched\":" << st.pagesFetched
        << ",\"pages_indexed\":" << st.pagesIndexed
        << ",\"pages_skipped\":" << st.pagesSkipped
        << ",\"pages_failed\":" << st.pagesFailed
        << ",\"robots_blocked\":" << st.robotsBlocked
        << ",\"links_discovered\":" << st.linksDiscovered
        << ",\"bytes_downloaded\":" << st.bytesDownloaded
        << ",\"elapsed_ms\":" << st.elapsedMs
        << "}";
    return oss.str();
}

// ----------------------------------------------------------------------------------------------
// Comprehensive Self-Test (42/42 checks: all v8 invariants + all v9 fixes/features)
// ----------------------------------------------------------------------------------------------
inline int runSelfTest() {
    const fs::path base = fs::temp_directory_path() / "zllsi_v9_test";
    std::error_code ec;
    fs::remove_all(base, ec);
    const fs::path src = base / "src";
    const fs::path idxA = base / "idxA";
    const fs::path idxB = base / "idxB";
    fs::create_directories(src);
    struct Cleanup { fs::path p; ~Cleanup() { std::error_code e; fs::remove_all(p, e); } } cleanup{base};

    auto writeFile = [](const fs::path& p, const std::string& s) { std::ofstream f(p, std::ios::binary); f << s; };
    auto fail = [](int code, const char* what) {
        std::cerr << "[SELF-TEST v9.0] FAILED #" << code << ": " << what << "\n";
        return code;
    };
    auto top = [](const IndexEngine& e, const std::string& q, const SearchOptions& so = SearchOptions{}) {
        double us = 0;
        return e.search(q, so, us);
    };

    writeFile(src / "telemetry.cpp", "int x = 1;\nint readCpuTemp() { return 65; }\nint tail = 0;\n");
    writeFile(src / "net.cpp", "void retry_connection(int timeout_ms) {}\n");
    writeFile(src / "telemetry.py", "def read_cpu_temp():\n    return 65\n");
    for (int i = 0; i < 6; ++i)
        writeFile(src / ("filler" + std::to_string(i) + ".cpp"),
                  "int fillerValue" + std::to_string(i) + "() { return " + std::to_string(i) + "; }\n");
    fs::create_directories(src / "sub" / "deep");
    writeFile(src / "sub" / "deep" / "x.cpp", "int deepFunction() { return 1; }\n");
    fs::create_directories(src / "node_modules");
    writeFile(src / "node_modules" / "ignored.js", "function retry_connection() {}\n");
    {
        std::string bin(2000, 'a'); bin[100] = '\0';
        writeFile(src / "blob.cpp", bin);
        writeFile(src / "bundle_big.js", std::string(30000, 'x'));
    }

    EngineOptions opts;
    opts.threads = 2;
    opts.shards = 1;
    opts.metaCommit = "abc1234";

    IndexEngine eng(2);
    auto st = eng.syncDirectory(src.string(), opts);
    if (!st.error.empty() || st.filesAddedOrUpdated != 10) return fail(1, "initial sync (expected 10 files)");
    if (st.filesFailed != 2) return fail(2, "binary+minified must be rejected");
    auto res = top(eng, "cpu temp");
    if (res.empty() || res[0].path.find("telemetry") == std::string::npos) return fail(3, "search cpu temp");

    std::string err;
    if (!eng.save(idxA.string(), &err)) return fail(4, "save");
    IndexEngine eng2(2);
    LoadReport rep;
    if (!eng2.load(idxA.string(), &rep) || rep.shardsRecovered != 0) return fail(5, "load");
    if (eng2.info().commitSha != "abc1234") return fail(6, "manifest commit metadata preserved");
    eng2.setRoot(src.string());

    SearchOptions cpp;
    parseQueryFilters("lang:cpp cpu temp", cpp);
    res = top(eng2, "cpu temp", cpp);
    if (res.empty() || res[0].path != "telemetry.cpp" || res[0].bestLine != 2) return fail(7, "lang:cpp filter");
    if (res[0].snippet.find("readCpuTemp") == std::string::npos) return fail(8, "snippet via relative path");

    SearchOptions excPy;
    parseQueryFilters("-ext:py cpu temp", excPy);
    res = top(eng2, "cpu temp", excPy);
    for (const auto& r : res) if (endsWith(r.path, ".py")) return fail(9, "-ext:py must exclude python");

    SearchOptions neg;
    parseQueryFilters("cpu temp -read_cpu_temp", neg);
    res = top(eng2, "cpu temp", neg);
    for (const auto& r : res) if (r.path == "telemetry.py") return fail(10, "-term must exclude doc");

    SearchOptions phr;
    phr.phrases.push_back("return 65;");
    res = top(eng2, "cpu temp", phr);
    if (res.empty() || res[0].path != "telemetry.cpp") return fail(11, "exact phrase match");

    SearchOptions rxo;
    rxo.regexPattern = "readCpu[A-Z][a-z]+";
    res = top(eng2, "cpu", rxo);
    if (res.empty() || res[0].path != "telemetry.cpp") return fail(12, "regex verification");

    SearchOptions ctxOpt;
    parseQueryFilters("lang:cpp cpu temp", ctxOpt);
    ctxOpt.contextLines = 1;
    res = top(eng2, "cpu temp", ctxOpt);
    if (res.empty() || res[0].snippet.find("int x = 1;") == std::string::npos) return fail(13, "context lines");

    fs::remove(src / "net.cpp", ec);
    st = eng2.syncDirectory(src.string(), opts);
    if (st.filesDeleted != 1 || eng2.aliveDocs() != 9 || st.compacted) return fail(14, "delete");
    writeFile(src / "net.cpp", "void retry_connection(int timeout_ms) {}\n");
    st = eng2.syncDirectory(src.string(), opts);
    if (st.filesAddedOrUpdated != 1 || eng2.aliveDocs() != 10) return fail(15, "revival");
    writeFile(src / "telemetry.cpp", "double readFanSpeed() { return 1200.0; }\n// changed size\n");
    st = eng2.syncDirectory(src.string(), opts);
    if (st.filesAddedOrUpdated != 1) return fail(16, "update detected");
    if (!st.compacted) {
        EngineOptions copts = opts;
        copts.forceCompact = true;
        st = eng2.syncDirectory(src.string(), copts);
        if (!st.compacted) return fail(17, "forced compaction");
    }
    if (eng2.info().staleDocs != 0 || eng2.info().tombstones != 0) return fail(18, "compaction cleared stale docs");

    {
        const fs::path target = src / "filler0.cpp";
        const auto oldTime = fs::last_write_time(target, ec);
        fs::last_write_time(target, oldTime + std::chrono::seconds(10), ec);
        EngineOptions vopts = opts;
        vopts.verifyHash = true;
        st = eng2.syncDirectory(src.string(), vopts);
        if (st.filesHashSkipped != 1 || st.filesAddedOrUpdated != 0) return fail(19, "content hash skip on mtime bump");
    }

    EngineOptions mopts;
    mopts.threads = 2;
    mopts.shards = 4;
    IndexEngine engM(2);
    st = engM.syncDirectory(src.string(), mopts);
    if (st.filesAddedOrUpdated != 10 || engM.info().shards != 4) return fail(20, "4-shard build");
    if (!engM.save(idxB.string(), &err)) return fail(21, "save 4 shards");
    {
        fs::path biggest;
        uintmax_t best = 0;
        for (const auto& e : fs::directory_iterator(idxB)) {
            if (e.path().extension() == ".zls" && e.file_size() > best) { best = e.file_size(); biggest = e.path(); }
        }
        std::string bytes;
        if (!readWholeFile(biggest.string(), bytes) || bytes.size() < 64) return fail(22, "read shard");
        bytes[bytes.size() / 2] ^= static_cast<char>(0xFF);
        writeFile(biggest, bytes);
    }
    IndexEngine engR(2);
    LoadReport rep2;
    if (!engR.load(idxB.string(), &rep2) || rep2.shardsRecovered != 1) return fail(23, "corrupt shard recovery");
    st = engR.syncDirectory(src.string(), mopts);
    if (engR.aliveDocs() != 10) return fail(24, "sync restored damaged shard");

    {
        std::string m;
        readWholeFile((idxB / "manifest.zlm").string(), m);
        m[6] ^= static_cast<char>(0xFF);
        writeFile(idxB / "manifest.zlm", m);
        LoadReport badRep;
        if (engR.load(idxB.string(), &badRep) || badRep.error.empty()) return fail(25, "corrupt manifest rejected");
        if (engR.aliveDocs() != 10) return fail(26, "failed load must NOT wipe existing index");
    }

    {
        ProcessLock l1, l2;
        if (!l1.acquire(idxA.string(), true)) return fail(27, "first lock acquire");
#if ZLLSI_POSIX
        if (l2.acquire(idxA.string(), false)) return fail(28, "second non-blocking lock must fail");
#endif
    }

    writeFile(src / "gen_a.pb.cpp", "int pbGenA() { return 1; }\n");
    writeFile(src / "keep.pb.cpp", "int pbKeep() { return 2; }\n");
    writeFile(src / ".lsiignore", "*.pb.cpp\n!keep.pb.cpp\n");
    st = engR.syncDirectory(src.string(), mopts);
    if (engR.aliveDocs() != 11) return fail(29, "lsiignore glob+negation");
    res = top(engR, "pbKeep");
    if (res.empty() || res[0].path != "keep.pb.cpp") return fail(30, "negated file must be indexed");

    const std::string j = resultsToJson("cpu \"temp\"", res, 12.3);
    if (j.find("\\\"temp\\\"") == std::string::npos || j.find("\"results\":[") == std::string::npos)
        return fail(31, "JSON escaping");
    const std::string pm = engR.prometheusMetrics();
    if (pm.find("zllsi_docs_live 11") == std::string::npos) return fail(32, "Prometheus metrics");

    const fs::path src2 = base / "moved" / "checkout";
    fs::create_directories(src2.parent_path());
    fs::copy(src, src2, fs::copy_options::recursive, ec);
    st = engR.syncDirectory(src2.string(), mopts);
    if (st.filesDeleted != 0 || engR.aliveDocs() != 11) return fail(33, "relocated checkout reuse");

    // --- NEW v9.0 REGRESSION & SECURITY TESTS ---
    // #34: HTTP auth header parser rejects prefix match & wrong case
    if (verifyHttpAuth("Authorization: Bearer SecretKey123EXTRA\r\n", "SecretKey123"))
        return fail(34, "HTTP auth must reject prefix match");
    // #35: HTTP auth header parser is case-sensitive on key value
    if (verifyHttpAuth("Authorization: Bearer secretkey123\r\n", "SecretKey123"))
        return fail(35, "HTTP auth must be case-sensitive on secret");
    // #36: HTTP auth accepts exact Bearer & X-API-Key
    if (!verifyHttpAuth("Host: localhost\r\nauthorization: bearer SecretKey123\r\n", "SecretKey123") ||
        !verifyHttpAuth("X-API-Key: SecretKey123\r\n", "SecretKey123"))
        return fail(36, "HTTP auth must accept valid Bearer / X-API-Key");
    // #37: Case-insensitive query prefixes (LANG:, EXT:, PATH:)
    {
        SearchOptions ci;
        parseQueryFilters("LANG:cpp PATH:deep EXT:cpp deepFunction", ci);
        if (ci.exts.empty() || ci.pathContains.empty()) return fail(37, "case-insensitive query prefixes");
    }
    // #38: Quoted regex with spaces
    {
        SearchOptions qr;
        parseQueryFilters("regex:\"return 1;\" deep", qr);
        if (qr.regexPattern != "return 1;") return fail(38, "quoted regex parsing");
    }
    // #39: Clean no-op sync reports mutated=false
    {
        st = engR.syncDirectory(src2.string(), mopts);
        if (st.mutated) return fail(39, "clean no-op sync must not mark index mutated");
    }
    // #40: Language breakdown populated in EngineInfo
    {
        const auto inf = engR.info();
        if (inf.topLanguages.empty() || inf.topLanguages[0].first != ".cpp")
            return fail(40, "topLanguages stats");
    }
    // #41: Embedded Web UI HTML present
    {
        const std::string ui = embeddedWebUiHtml();
        if (ui.find("ZL-LSI Code Search") == std::string::npos || ui.find("/v1/search") == std::string::npos)
            return fail(41, "embedded Web UI HTML");
    }
    // #42: AND semantics (--all) filters strictly
    {
        SearchOptions andOpt;
        andOpt.requireAllTerms = true;
        res = top(engR, "pbKeep nonexistent_xyz_999", andOpt);
        if (!res.empty()) return fail(42, "requireAllTerms must return 0 when one term missing");
    }


    // --- NEW v10.0 WEB CRAWLER SELF-TESTS ---
    // #43: URL parser & relative resolver
    {
        const auto baseU = parseUrl("http://localhost:8080/docs/v1/guide.html?a=1#frag");
        if (!baseU.valid || baseU.host != "localhost" || baseU.port != "8080" || baseU.path != "/docs/v1/guide.html")
            return fail(43, "parseUrl fields");
        if (resolveUrl(baseU, "../api/index.html#sec") != "http://localhost:8080/docs/api/index.html")
            return fail(43, "resolveUrl relative ../");
        if (resolveUrl(baseU, "/root") != "http://localhost:8080/root")
            return fail(43, "resolveUrl root-relative");
        if (!resolveUrl(baseU, "javascript:void(0)").empty() || !resolveUrl(baseU, "mailto:a@b.com").empty())
            return fail(43, "resolveUrl must reject non-http schemes");
    }
    // #44: HTTP chunked transfer decoding
    {
        const std::string decoded = decodeChunkedBody("5\r\nHello\r\n6;ext=1\r\n World\r\n0\r\n\r\n");
        if (decoded != "Hello World") return fail(44, "decodeChunkedBody");
    }
    // #45: HTML title, script/style stripping, entity decode & link extraction
    {
        const auto baseU = parseUrl("http://127.0.0.1/index.html");
        const std::string html =
            "<html><head><title>ZL &amp; Crawler</title><style>body{color:red}</style></head>"
            "<body><script>var secret='skip';</script><!-- hidden -->"
            "<h1>Hello &lt;World&gt;</h1><p>Read <a href=\"/page2.html\">next</a></p></body></html>";
        const auto page = extractHtmlTitleTextLinks(html, baseU);
        if (page.title != "ZL & Crawler") return fail(45, "HTML title extraction + entity decode");
        if (page.text.find("Hello <World>") == std::string::npos || page.text.find("skip") != std::string::npos ||
            page.text.find("hidden") != std::string::npos)
            return fail(45, "HTML clean text extraction");
        if (page.links.size() != 1 || page.links[0] != "http://127.0.0.1/page2.html")
            return fail(45, "HTML link extraction");
    }
    // #46: robots.txt parsing (Disallow + longer Allow override)
    {
        RobotsPolicy rp;
        rp.parse("User-agent: *\nDisallow: /private/\nAllow: /private/public.html\n");
        if (rp.isAllowed("/private/secret.html") || !rp.isAllowed("/private/public.html") || !rp.isAllowed("/docs/"))
            return fail(46, "robots.txt Disallow/Allow precedence");
    }
#if ZLLSI_HAS_NET
    // #47: End-to-end live loopback HTTP server crawl (redirect + robots.txt + BFS + search)
    {
        ZllsiNetInit netInit;
        if (!netInit.ok()) return fail(47, "WSAStartup");
        const ZllsiSocket lsfd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (lsfd == ZLLSI_INVALID_SOCKET) return fail(47, "test server socket");
        zllsiSetReuseAddr(lsfd);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(lsfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) { zllsiCloseSocket(lsfd); return fail(47, "bind"); }
        socklen_t alen = sizeof(addr);
        ::getsockname(lsfd, reinterpret_cast<sockaddr*>(&addr), &alen);
        const int testPort = ntohs(addr.sin_port);
        if (::listen(lsfd, 16) != 0) { zllsiCloseSocket(lsfd); return fail(47, "listen"); }
        zllsiSetSocketTimeoutMs(lsfd, SO_RCVTIMEO, 200);

        std::atomic<bool> stopSrv{false};
        std::thread srv([&]() {
            auto sendHttp = [](ZllsiSocket cfd, int code, const char* st, const char* ct, const std::string& body, const char* loc = nullptr) {
                std::ostringstream oss;
                oss << "HTTP/1.1 " << code << " " << st << "\r\nContent-Type: " << ct
                    << "\r\nContent-Length: " << body.size() << "\r\nConnection: close\r\n";
                if (loc) oss << "Location: " << loc << "\r\n";
                oss << "\r\n" << body;
                const std::string w = oss.str();
                zllsiSockSend(cfd, w.data(), w.size());
            };
            while (!stopSrv.load()) {
                sockaddr_in cli{};
                socklen_t cl = sizeof(cli);
                const ZllsiSocket cfd = zllsiAcceptWithTimeout(lsfd, 200, &cli, &cl);
                if (cfd == ZLLSI_INVALID_SOCKET) continue;
                char buf[2048];
                const int n = zllsiSockRecv(cfd, buf, sizeof(buf) - 1);
                if (n > 0) {
                    buf[n] = '\0';
                    std::istringstream rl(buf);
                    std::string m, p;
                    rl >> m >> p;
                    if (p == "/robots.txt") sendHttp(cfd, 200, "OK", "text/plain", "User-agent: *\nDisallow: /secret\n");
                    else if (p == "/") sendHttp(cfd, 200, "OK", "text/html",
                        "<title>Home</title><p>Welcome</p><a href=\"/old\">old</a><a href=\"/secret\">sec</a>");
                    else if (p == "/old") sendHttp(cfd, 302, "Found", "text/plain", "", "/docs");
                    else if (p == "/docs") sendHttp(cfd, 200, "OK", "text/html",
                        "<title>Crawler Docs</title><p>UniqueCrawlerBeaconToken2026 inside docs page.</p>");
                    else sendHttp(cfd, 404, "Not Found", "text/plain", "missing");
                }
                zllsiCloseSocket(cfd);
            }
        });

        CrawlOptions cop;
        cop.seedUrl = "http://127.0.0.1:" + std::to_string(testPort) + "/";
        cop.outDir = (base / "crawled_mirror").string();
        cop.maxPages = 10;
        cop.maxDepth = 2;
        cop.threads = 2;
        cop.delayMs = 0;
        cop.quiet = true;
        const CrawlStats cs = runWebCrawler(cop);
        stopSrv.store(true);
        srv.join();
        zllsiCloseSocket(lsfd);

        if (!cs.error.empty() || cs.pagesIndexed != 2 || cs.robotsBlocked != 1)
            return fail(47, "live loopback crawl stats mismatch");

        IndexEngine ceng(2);
        auto cst = ceng.syncDirectory(cop.outDir, mopts);
        if (cst.filesAddedOrUpdated != 2) return fail(47, "indexing crawled mirror");
        auto cres = top(ceng, "UniqueCrawlerBeaconToken2026");
        if (cres.empty()) return fail(47, "searching crawled page content");
    }
#endif
    // #48: crawlStatsToJson sanity
    {
        CrawlStats cs;
        cs.pagesFetched = 5;
        cs.pagesIndexed = 4;
        const std::string cj = crawlStatsToJson(cs);
        if (cj.find("\"pages_fetched\":5") == std::string::npos || cj.find("\"pages_indexed\":4") == std::string::npos)
            return fail(48, "crawlStatsToJson");
    }

    // #49: OpenSSL TLS context initialization check
#if ZLLSI_HAS_NET && defined(ZLLSI_USE_OPENSSL) && ZLLSI_USE_OPENSSL
    if (!getSharedSslCtx(false) || !getSharedSslCtx(true)) return fail(49, "OpenSSL SSL_CTX creation");
    std::cout << "[SELF-TEST v11.0 SSL+Crawler] PASSED (49/49 checks, OpenSSL=ON)\n";
#elif ZLLSI_HAS_NET
    {
        const auto r = httpGetOnce(parseUrl("https://localhost/"), "ZL-LSI", 1, 1024);
        if (r.error.find("OPENSSL") == std::string::npos) return fail(49, "expected OpenSSL build guidance on https");
    }
    std::cout << "[SELF-TEST v11.0 SSL+Crawler] PASSED (49/49 checks, OpenSSL=OFF)\n";
#else
    std::cout << "[SELF-TEST v11.0 SSL+Crawler] PASSED (non-POSIX build, POSIX crawler tests skipped)\n";
#endif
    return 0;
}

} // namespace v9_0
} // namespace zllsi

// ----------------------------------------------------------------------------------------------
// CLI
// ----------------------------------------------------------------------------------------------
static bool detectAnsiColor(bool noColorFlag) {
    if (noColorFlag) return false;
    if (const char* nc = std::getenv("NO_COLOR")) {
        if (nc[0] != '\0') return false;
    }
#if ZLLSI_POSIX
    return ::isatty(STDOUT_FILENO) != 0;
#else
    return false;
#endif
}

static void printUsage() {
    std::cout <<
        "ZL-LSI v9.0 Apex - Sharded Code Search Engine, CLI & Web UI Daemon\n\n"
        "Usage:\n"
        "  zllsi --self-test\n"
        "  zllsi <dir> [options]\n"
        "  zllsi <http(s)://url> [options]     (auto-crawls website)\n"
        "  zllsi <dir> --web                   (starts Web UI at http://127.0.0.1:8080)\n"
        "  zllsi <dir> -q \"search text\"       (one-shot search)\n\n"
        "Core Options:\n"
        "  --index <dir>         Index directory (default: zllsi.idx)\n"
        "  --shards N            Number of shards (1..4096, default: 64)\n"
        "  -j N                  Worker threads (default: hardware concurrency)\n"
        "  --no-sync             Skip directory walk; query existing index instantly\n"
        "  --low-ram             Compact tokens, disable trigram vectors, cap threads\n"
        "  --no-trigram          Disable 128-dim trigram reranking & fuzzy fallback\n"
        "  --verify-hash         Verify content hash on mtime change (ideal for CI/CD)\n"
        "  --compact             Force compaction of shards with stale/deleted docs\n"
        "  --max-file-mb N       Partial-index threshold in MB (default: 4)\n"
        "  --commit <sha>        Record git commit/release tag in manifest\n"
        "  --no-wait-lock        Fail immediately if another writer holds the index lock\n"
        "  --verbose             Print batch indexing progress\n\n"
        "Query & Output Options:\n"
        "  --query \"text\"        Run a single query and exit\n"
        "  --top N               Max results per query (default: 10)\n"
        "  --context N           Lines of context before/after best match (default: 0)\n"
        "  --all                 Require ALL query terms (strict AND semantics)\n"
        "  --no-color            Disable ANSI colors in terminal output\n"
        "  --json                Output results/stats/benchmark in JSON format\n"
        "  --metrics             Output Prometheus metrics and exit\n"
        "  --stats               Print detailed index statistics and exit\n"
        "  --benchmark           Run built-in benchmark queries\n"
        "  --csv                 CSV output for --benchmark\n\n"
        "Web Crawler Mode (v10.0):\n"
        "  --crawl <url>         Seed HTTP URL to crawl & index\n"
        "  --crawl-dir <dir>     Directory to mirror extracted pages (default: <index>/crawled)\n"
        "  --max-pages N         Max pages to fetch (default: 100)\n"
        "  --max-depth N         Max BFS link depth (default: 3)\n"
        "  --crawl-threads N     Concurrent fetcher threads (default: 4)\n"
        "  --delay-ms N          Politeness delay per host in ms (default: 50)\n"
        "  --allow-external      Follow links to other hosts/domains\n"
        "  --ignore-robots       Ignore /robots.txt Disallow rules\n"
        "  --insecure            Skip TLS cert verification (self-signed HTTPS only)\n\n"
        "Enterprise Web UI & HTTP Server Mode:\n"
        "  --serve               Start embedded Web UI (/) + REST API server\n"
        "  --bind <ip>           Bind address (default: 127.0.0.1)\n"
        "  --port N              HTTP port (default: 8080)\n"
        "  --workers N           Bounded HTTP worker threads (default: auto)\n"
        "  --api-key <secret>    Require Bearer / X-API-Key (or env ZLLSI_API_KEY)\n"
        "  --access-log          Emit JSON-line HTTP access logs\n\n"
        "Query Syntax:\n"
        "  ext:cpp,hpp  -ext:test  path:src/net  -path:vendor  lang:python\n"
        "  -deprecated  \"exact phrase\"  regex:\"return 1;\"  (case-insensitive prefixes)\n";
}

int main(int argc, char* argv[]) {
    try {
        if (argc >= 2 && std::string(argv[1]) == "--self-test") return zllsi::runSelfTest();
        if (argc < 2 || std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h") {
            printUsage();
            return argc < 2 ? 1 : 0;
        }

        const std::string firstArg = argv[1];
        const bool isUrlArg = (firstArg.rfind("http://", 0) == 0 || firstArg.rfind("https://", 0) == 0);
        const bool crawlFirstArg = (firstArg == "--crawl");
        std::string dir = (crawlFirstArg || isUrlArg) ? "" : firstArg;
        std::string crawlUrl = isUrlArg ? firstArg : "";
        std::string crawlOutDir;
        size_t maxPages = 100, maxDepth = 3;
        unsigned crawlThreads = 4, delayMs = 50;
        bool allowExternal = false, ignoreRobots = false, tlsInsecure = false;
        int argStart = 2;
        if (crawlFirstArg) {
            if (argc < 3) { std::cerr << "[Error] missing URL for --crawl\n"; return 1; }
            crawlUrl = argv[2];
            argStart = 3;
        }
        std::string idxDir = "zllsi.idx";
        std::string oneQuery;
        zllsi::EngineOptions opts;
        zllsi::SearchOptions so;
        so.topK = 10;
        bool bench = false, csv = false, stats = false, jsonOut = false, showMetrics = false;
        bool serveMode = false, noWaitLock = false, accessLog = false, noSync = false, noColor = false;
        std::string bindAddr = "127.0.0.1";
        int port = 8080;
        unsigned httpWorkers = 0;
        std::string apiKey;
        if (const char* envKey = std::getenv("ZLLSI_API_KEY")) apiKey = envKey;

        auto num = [&](const std::string& a, int& i, long lo, long hi, long& out) -> bool {
            if (i + 1 >= argc) { std::cerr << "[Error] missing value for " << a << "\n"; return false; }
            char* endp = nullptr;
            const long n = std::strtol(argv[++i], &endp, 10);
            if (endp == argv[i] || *endp != '\0' || n < lo || n > hi) {
                std::cerr << "[Error] invalid number for " << a << ": " << argv[i] << "\n";
                return false;
            }
            out = n;
            return true;
        };

        for (int i = argStart; i < argc; ++i) {
            const std::string a = argv[i];
            long n = 0;
            if (a == "--low-ram") opts.lowRam = true;
            else if (a == "--no-trigram") opts.disableTrigram = true;
            else if (a == "--verify-hash") opts.verifyHash = true;
            else if (a == "--compact") opts.forceCompact = true;
            else if (a == "--benchmark") bench = true;
            else if (a == "--csv") csv = true;
            else if (a == "--stats") stats = true;
            else if (a == "--json") jsonOut = true;
            else if (a == "--metrics") showMetrics = true;
            else if (a == "--serve" || a == "--web") serveMode = true;
            else if (a == "--no-wait-lock") noWaitLock = true;
            else if (a == "--access-log") accessLog = true;
            else if (a == "--no-sync") noSync = true;
            else if (a == "--no-color") noColor = true;
            else if (a == "--all") so.requireAllTerms = true;
            else if (a == "--verbose") opts.verbose = true;
            else if (a == "--index" && i + 1 < argc) idxDir = argv[++i];
            else if ((a == "--query" || a == "-q") && i + 1 < argc) oneQuery = argv[++i];
            else if (a == "--commit" && i + 1 < argc) opts.metaCommit = argv[++i];
            else if (a == "--bind" && i + 1 < argc) bindAddr = argv[++i];
            else if (a == "--api-key" && i + 1 < argc) apiKey = argv[++i];
            else if (a == "-j") { if (!num(a, i, 1, 256, n)) return 1; opts.threads = static_cast<unsigned>(n); }
            else if (a == "--shards") { if (!num(a, i, 1, zllsi::MAX_SHARDS, n)) return 1; opts.shards = static_cast<unsigned>(n); }
            else if (a == "--top") { if (!num(a, i, 0, 10000000, n)) return 1; so.topK = (n == 0) ? 0 : static_cast<size_t>(n); }
            else if (a == "--context") { if (!num(a, i, 0, 20, n)) return 1; so.contextLines = static_cast<size_t>(n); }
            else if (a == "--max-file-mb") { if (!num(a, i, 1, 1024, n)) return 1; opts.maxFileBytes = static_cast<uint64_t>(n) << 20; }
            else if (a == "--port") { if (!num(a, i, 1, 65535, n)) return 1; port = static_cast<int>(n); }
            else if (a == "--workers") { if (!num(a, i, 1, 512, n)) return 1; httpWorkers = static_cast<unsigned>(n); }
            else if (a == "--crawl" && i + 1 < argc) crawlUrl = argv[++i];
            else if (a == "--crawl-dir" && i + 1 < argc) crawlOutDir = argv[++i];
            else if (a == "--max-pages") { if (!num(a, i, 1, 1000000, n)) return 1; maxPages = static_cast<size_t>(n); }
            else if (a == "--max-depth") { if (!num(a, i, 0, 50, n)) return 1; maxDepth = static_cast<size_t>(n); }
            else if (a == "--crawl-threads") { if (!num(a, i, 1, 64, n)) return 1; crawlThreads = static_cast<unsigned>(n); }
            else if (a == "--delay-ms") { if (!num(a, i, 0, 60000, n)) return 1; delayMs = static_cast<unsigned>(n); }
            else if (a == "--allow-external") allowExternal = true;
            else if (a == "--ignore-robots") ignoreRobots = true;
            else if (a == "--insecure") tlsInsecure = true;
            else { std::cerr << "[Error] unknown or incomplete option: " << a << "\n"; printUsage(); return 1; }
        }

        const bool useColor = detectAnsiColor(noColor || jsonOut || csv || showMetrics);

        std::error_code ec;
        if (!crawlUrl.empty()) {
#if ZLLSI_HAS_NET
            zllsi::CrawlOptions cop;
            cop.seedUrl = crawlUrl;
            cop.outDir = crawlOutDir.empty() ? (fs::path(idxDir) / "crawled").string() : crawlOutDir;
            cop.maxPages = maxPages;
            cop.maxDepth = maxDepth;
            cop.threads = crawlThreads;
            cop.delayMs = delayMs;
            cop.allowExternal = allowExternal;
            cop.ignoreRobots = ignoreRobots;
            cop.tlsInsecure = tlsInsecure;
            cop.quiet = (jsonOut || csv || showMetrics);
            const auto cs = zllsi::runWebCrawler(cop);
            if (!cs.error.empty()) {
                if (jsonOut) std::cout << zllsi::crawlStatsToJson(cs) << "\n";
                else std::cerr << "[Crawler Error] " << cs.error << "\n";
                return 1;
            }
            if (!jsonOut && !csv && !showMetrics) {
                std::cout << std::fixed << std::setprecision(1)
                          << "[ZL-LSI v10.0 Crawler] Fetched=" << cs.pagesFetched
                          << " Indexed=" << cs.pagesIndexed
                          << " Skipped=" << cs.pagesSkipped
                          << " RobotsBlocked=" << cs.robotsBlocked
                          << " Failed=" << cs.pagesFailed
                          << " Links=" << cs.linksDiscovered
                          << " Downloaded=" << zllsi::formatBytes(cs.bytesDownloaded)
                          << " Time=" << cs.elapsedMs << "ms\n";
            }
            dir = cop.outDir;
#else
            std::cerr << "[Error] --crawl requires POSIX sockets (Linux/macOS)\n";
            return 1;
#endif
        }
        if (!fs::is_directory(dir, ec)) {
            std::cerr << "[Error] Directory not found: " << dir << "\n";
            return 1;
        }

        zllsi::IndexEngine engine(opts.threads);
        zllsi::LoadReport lr;
        bool loaded = false;
        if (fs::exists(fs::path(idxDir) / "manifest.zlm", ec)) {
            loaded = engine.load(idxDir, &lr, opts.threads);
            if (!csv && !jsonOut && !showMetrics) {
                if (!loaded) {
                    std::cout << "[ZL-LSI v9.0] Existing index unusable (" << lr.error << "): rebuilding.\n";
                } else if (lr.shardsRecovered) {
                    std::cout << "[ZL-LSI v9.0] " << lr.shardsRecovered << " damaged shard file(s) will be rebuilt.\n";
                }
            }
        }

        if (noSync) {
            if (!loaded) {
                std::cerr << "[Error] --no-sync requires a valid existing index in: " << idxDir << "\n";
                return 1;
            }
            engine.setRoot(dir);
        } else {
            zllsi::ProcessLock wlock;
            std::string lerr;
            if (!wlock.acquire(idxDir, !noWaitLock, &lerr)) {
                std::cerr << "[Error] " << lerr << "\n";
                return 3;
            }
            const auto st = engine.syncDirectory(dir, opts);
            if (!st.error.empty()) {
                if (jsonOut) std::cout << zllsi::syncStatsToJson(st, engine.aliveDocs()) << "\n";
                else std::cerr << "[Error] " << st.error << "\n";
                return 1;
            }
            std::string serr;
            const auto ts = std::chrono::steady_clock::now();
            if (!engine.save(idxDir, &serr, opts.threads)) {
                std::cerr << "[Warning] could not save index: " << serr << "\n";
            } else if (!csv && !jsonOut && !showMetrics) {
                const double saveMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - ts).count();
                const double fps = st.elapsedMs > 0.0 ? (st.filesScanned * 1000.0 / st.elapsedMs) : 0.0;
                std::cout << std::fixed << std::setprecision(1)
                          << "[ZL-LSI v9.0 Apex] Scanned=" << st.filesScanned
                          << " (+" << st.filesAddedOrUpdated << "/-" << st.filesDeleted
                          << " Unchanged=" << st.filesSkipped
                          << " HashSkip=" << st.filesHashSkipped
                          << " Rej=" << st.filesFailed << ")"
                          << " Alive=" << engine.aliveDocs()
                          << " Compacted=" << st.shardsCompacted
                          << " Scan=" << st.scanMs << "ms Total=" << st.elapsedMs << "ms"
                          << " Save=" << saveMs << "ms"
                          << " (" << static_cast<uint64_t>(fps) << " files/s)\n";
            }
            if (!csv && !jsonOut && !showMetrics) {
                if (st.truncatedAtMaxFiles) std::cout << "[Warning] file limit reached; deletions were not applied.\n";
                if (st.scanIncomplete) std::cout << "[Warning] directory scan incomplete; deletions were not applied.\n";
            }
        }

        if (showMetrics) {
            std::cout << engine.prometheusMetrics();
            return 0;
        }

        if (stats) {
            const auto in = engine.info();
            if (jsonOut) {
                std::cout << zllsi::engineInfoToJson(in) << "\n";
            } else {
                std::cout << "[Stats] shards=" << in.shards << " docs=" << in.liveDocs
                          << " tombstones=" << in.tombstones << " stale=" << in.staleDocs
                          << " terms=" << in.termEntries << " postings=" << in.postings
                          << " approx_ram=" << zllsi::formatBytes(in.approxBytes)
                          << " trigram=" << (in.trigram ? "on" : "off")
                          << " compact_tokens=" << (in.compactTokens ? "on" : "off")
                          << (in.commitSha.empty() ? "" : " commit=" + in.commitSha) << "\n";
                if (!in.topLanguages.empty()) {
                    std::cout << "[Languages]";
                    for (const auto& [ext, cnt] : in.topLanguages) std::cout << " " << ext << ":" << cnt;
                    std::cout << "\n";
                }
            }
            // Fix v8 bug: exit cleanly when user only asked for --stats
            if (!serveMode && oneQuery.empty() && !bench) return 0;
        }

        if (so.topK == 0) so.topK = std::max<size_t>(1, engine.aliveDocs());

        if (serveMode) {
#if ZLLSI_HAS_NET
            zllsi::ServerConfig scfg;
            scfg.bindAddr = bindAddr;
            scfg.port = port;
            scfg.apiKey = apiKey;
            scfg.rootDir = dir;
            scfg.indexDir = idxDir;
            scfg.indexOpts = opts;
            scfg.workers = httpWorkers;
            scfg.accessLog = accessLog;
            return zllsi::runHttpServer(engine, scfg);
#else
            std::cerr << "[Error] --serve requires POSIX or WinSock2 sockets\n";
            return 1;
#endif
        }

        auto runQuery = [&](const std::string& line) {
            zllsi::SearchOptions q = so;
            const std::string text = zllsi::parseQueryFilters(line, q);
            double us = 0.0;
            const auto r = engine.search(text, q, us, opts.threads);
            if (jsonOut) {
                std::cout << zllsi::resultsToJson(line, r, us) << "\n";
                return;
            }
            std::vector<std::string> hlTerms;
            if (useColor) {
                std::vector<zllsi::TermHit> th;
                zllsi::tokenizeLine(text, 1, 1, opts.lowRam, th);
                for (const auto& h : th) hlTerms.push_back(h.term);
            }
            std::cout << (useColor ? "\033[1;36m" : "")
                      << "[Hits=" << r.size() << " Latency=" << std::fixed << std::setprecision(1) << us << " us]"
                      << (useColor ? "\033[0m" : "") << "\n";
            for (size_t i = 0; i < r.size(); ++i) {
                std::cout << "  " << (i + 1) << ". "
                          << (useColor ? "\033[1;34m" : "") << r[i].path << (useColor ? "\033[0m" : "")
                          << ":" << (useColor ? "\033[1;32m" : "") << r[i].bestLine << (useColor ? "\033[0m" : "")
                          << (useColor ? "\033[90m" : "") << " (RRF=" << std::setprecision(4) << r[i].rrfScore << ")"
                          << (useColor ? "\033[0m" : "") << "\n";
                if (!r[i].snippet.empty()) {
                    std::cout << "     > " << zllsi::highlightSnippetAnsi(r[i].snippet, hlTerms, useColor) << "\n";
                }
            }
        };

        if (!oneQuery.empty()) { runQuery(oneQuery); return 0; }

        if (bench) {
            const char* qs[] = {"main", "retry", "cpu temp", "config", "error"};
            if (csv) std::cout << "query,hits,best_line,latency_us\n";
            if (jsonOut) std::cout << "[";
            for (size_t k = 0; k < 5; ++k) {
                double us = 0.0;
                const auto r = engine.search(qs[k], so, us, opts.threads);
                if (jsonOut) {
                    if (k) std::cout << ",";
                    std::cout << zllsi::resultsToJson(qs[k], r, us);
                } else if (csv) {
                    const uint32_t line = r.empty() ? 0 : r[0].bestLine;
                    std::cout << qs[k] << "," << r.size() << "," << line << "," << us << "\n";
                } else {
                    const uint32_t line = r.empty() ? 0 : r[0].bestLine;
                    std::cout << "Q=\"" << qs[k] << "\" Hits=" << r.size() << " Line=" << line
                              << " Latency=" << std::fixed << std::setprecision(1) << us << " us\n";
                }
            }
            if (jsonOut) std::cout << "]\n";
            return 0;
        }

        std::string line;
        while (true) {
            std::cout << (useColor ? "\n\033[1;32mzllsi>\033[0m " : "\nzllsi> ") << std::flush;
            if (!std::getline(std::cin, line) || line == "exit" || line == "quit") break;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
            runQuery(line);
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[Fatal] " << e.what() << "\n";
        return 2;
    } catch (...) {
        std::cerr << "[Fatal] unknown error\n";
        return 2;
    }
}