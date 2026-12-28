# WAF Checker

[![GitHub Release](https://img.shields.io/github/v/release/SecH0us3/waf-checker?color=blue&label=release)](https://github.com/SecH0us3/waf-checker/releases)
[![GitHub Action](https://img.shields.io/badge/action-v1-blue?logo=githubactions&logoColor=white)](https://github.com/SecH0us3/waf-checker/releases)
[![Coverage: Core](https://img.shields.io/badge/coverage%3A%20core-93.0%25-brightgreen)](packages/core)
[![Coverage: CLI](https://img.shields.io/badge/coverage%3A%20cli-93.5%25-brightgreen)](packages/cli)
[![Tests](https://img.shields.io/badge/tests-366%20passed-brightgreen)]()

This project helps you check how well your Web Application Firewall (WAF) protects your product against common web attacks. It can be run as a Cloudflare Worker (with a built-in interactive Web UI) or as a standalone Node.js CLI tool.

## 🧪 Test Coverage & Status

All packages are thoroughly tested with automated unit, integration, property-based (fast-check fuzzing), network resilience, and reverse engineering suites (100% SSRF safety compliance, protocol evasion techniques, and report formatters):

| Package | Line Coverage | Statements | Functions | Test Suite |
| :--- | :---: | :---: | :---: | :---: |
| [**`@waf-checker/core`**](packages/core) | `93.0%` 🟢 | `92.6%` | `96.4%` | 🟢 282 passing |
| [**`@waf-checker/cli`**](packages/cli) | `93.5%` 🟢 | `92.8%` | `96.7%` | 🟢 54 passing |
| [**`@waf-checker/worker`**](packages/worker) | `Passing` 🟢 | — | — | 🟢 30 passing |
| **Total Monorepo Suite** | **`93.2%`** | **`92.7%`** | **`96.6%`** | **🟢 366 tests passing** |

## Features

### Core Testing
- Enter a target URL, pick HTTP methods (GET, POST, etc.), and attack categories.
- Sends requests with attack payloads (in parameters, headers, or as file paths).
- Color-coded terminal and web results: 🟢 403/BLOCKED = blocked, 🔴 2xx/5xx = potential bypass, 🟠 3xx = redirect.
- Results displayed in a filterable table with details for each payload.
- Subtle inline **`?`** help buttons next to every attack category and scan setting in the Web UI open a modal explaining what each check sends, how it behaves, concrete payload examples, and runtime caveats.

### 🔎 Effective Bypass Status & Request/`curl` Inspector (Web UI)
- **Effective bypass status in the table:** When a **User-Agent**, **IP header**, **Host:port**, or **HTTP version** (`HTTP/2` / `HTTP/1.0`, CLI wire-level transport; disable with `--no-http-version-bypass`) bypass succeeds against an initially blocked request, the Web UI results table, summary bars, status filters, sorting, and category highlights show the **effective bypass status** (for example, red **`200`** with **`was 403`** underneath) instead of a green `403`, and remove `payload-green` from the payload.
- **API & exports keep baseline status:** JSON, SARIF, virtual-patch exports, and the REST API still return the original baseline `AuditResultItem.status` (e.g. `403`) alongside `userAgentBypass` / `ipHeaderBypass` / `hostPortBypass` / `httpVersionBypass` so stats, diffing, retest, SARIF, and JUnit semantics remain unchanged. Web UI exports (JSON, SARIF, and virtual-patch requests) strip captured `exchange` snapshots before exporting or POSTing back to the Worker.
- **Request/Response & `curl` inspector:** Click any row or its **🔍 Inspect** button to open a modal showing the raw HTTP request, raw HTTP response, and a shell-safe `curl` command (with `--http1.1` enabled by default to match the scanner's HTTP/1.1 requests and a persistent **Force --http1.1** toggle to let `curl` negotiate HTTP/2, `-g` to disable globbing on `[]`/`{}`, `-I` for `HEAD` requests, `--path-as-is` for traversal/encoded-slash paths, `--resolve` for Origin IP Override, and ANSI-C `\x27` quoting when control characters appear). For bypassed rows, the inspector opens on the primary bypass hit by default and lets you switch between all bypass hits and the initial blocked request.
- **CDN Cache HIT detection:** Responses served from a CDN or reverse-proxy cache (`cf-cache-status`, `x-cache`, RFC 9211 `cache-status`, `x-cache-hits`, or positive `age` without an explicit non-HIT status) carry `cacheHit` metadata and display a **📦 Cache HIT** badge in the table (with a notice in the inspector). Regular cached `exposed`/`passed` findings drop in severity by 3.0 (floor 1.0); allow-list bypasses remain `critical` (9.5) even on a Cache HIT (the `403 → 200` transition proves the WAF was bypassed before cache), and Open Redirect findings stay unchanged (6.0).
- **Cloudflare Worker note:** When inspecting a target detected as Cloudflare (`wafType`), the inspector notes that when hosted on Cloudflare Workers, the Web UI sends HTTP/1.1 subrequests from a Cloudflare edge IP (which can differ from a local `curl` due to TLS/JA4 fingerprint, client IP/ASN, or Worker-to-Cloudflare routing) and points to `@waf-checker/cli` for direct testing without Worker edge effects.
- **Redaction & truncation:** Sensitive headers (exact list plus pattern matching for `token`, `secret`, `key`, `auth`, `session`, `password`, `cookie`, `credential`, etc.), URL-bearing headers (`Location`, `Content-Location`, `Referer`, `Refresh`, `Link`), URL query/fragment secrets, and sensitive JSON/form body keys are redacted before truncation (`2048` body chars, `50` headers, `512` chars per header value). Extracted request secrets are scrubbed from captured headers and bodies, and truncation warnings are shown next to `curl` whenever request headers or body were trimmed.
- **DNS resolution note:** `isValidTargetUrl` validates URL strings and literal IP ranges rather than resolving DNS; if you self-host the Worker inside an internal network, a hostname resolving to an internal IP could return up to `2048` characters of response body when `?includeExchange=1` is enabled.

### 🕵️ WAF Reverse Engineering & CRS Matrix (`--reverse`)
- **OWASP Core Rule Set (CRS v3/v4) Mapping**: Audits active vs disabled rule IDs (`920xxx`, `921xxx`, `930xxx`, `931xxx`, `932xxx`, `933xxx`, `934xxx`, `941xxx`, `942xxx`, `943xxx`, `944xxx`) with Paranoia Levels (PL1-PL4).
- **Inspection Body Limit Detection**: Binary search probing (8KB – 128KB, precision ~1KB) to identify buffer truncation boundaries.
- **Anomaly Scoring Mode Detection**: Probes collaborative scoring mode vs strict regex blocking mode and identifies score thresholds.
- **Safe Rate Limit Probing**: Safe ramp-up up to 30 req/s with immediate early termination upon HTTP 429 and `Retry-After` extraction.

### 🛡️ WAF Virtual Patching & Auto-Remediation (`--patch` / `patch` command)
- **Instant Mitigation**: Automatically transforms detected WAF bypasses (HTTP 200) into ready-to-deploy firewall rules, reverse proxy configurations, and Infrastructure-as-Code (Terraform HCL / Cloud CLI).
- **Supported Platforms (11 Dialects)**:
  - **Cloudflare WAF**: Wirefilter expressions (`http.request.uri.query contains ...` / `matches ...`) & `cloudflare_ruleset` Terraform HCL.
  - **AWS WAF v2**: Native JSON Rule Statements (`ByteMatchStatement`, `RegexPatternSet`, `OrStatement`) & `aws_wafv2_rule_group` Terraform HCL.
  - **Google Cloud Armor**: CEL expressions (`request.path.matches(...)`, `request.headers[...]`), `gcloud compute security-policies` CLI commands, & Terraform `google_compute_security_policy`.
  - **Azure WAF (Front Door & App Gateway)**: Custom Rule JSON definitions, `az network front-door waf-policy` CLI commands, & Terraform `azurerm_cdn_frontdoor_firewall_policy`.
  - **ModSecurity & OWASP Coraza**: OWASP CRS-compatible `SecRule` directives (SecLang) with `@pm` token collapsing. Supported via `--patch modsecurity` or `--patch coraza`.
  - **NGINX**: Native `location ~* \.(ext)$ { return 403; }`, `location ~ /\.(git|svn)`, and `map` configuration blocks.
  - **HAProxy**: High-performance native ACLs (`path_end -i`, `path_beg -i`, `query -m sub -i`, `req.hdr()`) with `http-request deny deny_status 403`.
  - **Caddy Server**: Idiomatic Caddyfile named matchers (`@waf_patch_*`) with CEL expressions (`expression {http.request.uri.query}.matches(...)`) and `respond 403`.
  - **Apache HTTP Server**: `mod_rewrite` rules (`RewriteCond %{QUERY_STRING}` / `%{REQUEST_URI}` / `%{HTTP_USER_AGENT}` + `RewriteRule ^ - [F,L]`) for `httpd.conf`, `<VirtualHost>`, or `.htaccess`. Supported via `--patch apache`.
  - **Envoy Proxy**: Route entries matching `:path`/headers via RE2 `safe_regex` with `direct_response: 403` (or forward-and-tag in simulate mode) for a route_configuration virtual_host. Supported via `--patch envoy`.
  - **Kubernetes Ingress (K8s)**: Production-ready `kind: Ingress` YAML manifests with `nginx.ingress.kubernetes.io/server-snippet` annotations.
- **Dual-Tier Defense**:
  - **Strict Hotfix**: Exact token signatures with **0% false positive risk** for immediate zero-day incident response.
  - **Heuristic Pattern**: Generalized regular expressions covering the entire vulnerability class structure.
- **Web UI Remediation Studio**: Interactive dashboard modal with live previews across all vendors, 1-click clipboard copy, format toggles, and file export.

### 🎯 Severity & Fix-First Priorities
- Every finding gets a `severity` (`critical` / `high` / `medium` / `low`) and a 0-10 `severityScore`: the category's impact tier (the same one SARIF uses), raised when the origin answered with content (`exposed`) and lowered when it served nothing (404/5xx). A payload bypass alone never reaches critical; an allow-list or protocol bypass (User-Agent / IP-header / Host:port / HTTP version) remains `critical` (9.5) even on a CDN cache hit because the `403 → 200` transition proves the WAF was bypassed before cache. Regular cached `exposed`/`passed` findings drop by 3.0 (floor 1.0), while Open Redirect stays unchanged (6.0).
- Findings are grouped into a short **Fix First** list (category × kind, most severe first) with what to do about each: in the CLI summary, the Markdown report, the JSON report/`--json` (`priorities`), and the Web UI (panel + per-row badges). `summary.findingsBySeverity` counts findings per level.

### Attack Categories (28 total)
SQL Injection, XSS, Command Injection, Path Traversal, SSRF, Local File Inclusion, Sensitive Files, Open Redirect, SSTI, XXE, NoSQL Injection, GraphQL Injection, JWT Attack (Header), JWT Attack (Param), Prototype Pollution (JSON Body), Prototype Pollution (URL/Param), LDAP Injection, XPath Injection, Spreadsheet Formula Injection, Log4Shell (JNDI), CRLF Injection, HTTP Parameter Pollution, User-Agent, IP Bypass, HTTP Request Smuggling, Web Cache Poisoning, UTF8/Unicode Bypass, WAF Inspection Limit Bypass (Padding).

### WAF Detection
- Auto-detect WAF type before testing (Cloudflare, AWS WAF, OWASP Coraza, BunkerWeb, ModSecurity, Akamai, Imperva, F5 BIG-IP, etc.).
- Suggests specific bypass techniques based on detected WAF.
- Can auto-switch to WAF-specific advanced payloads.

### 🧩 Bot-Management Challenge Detection
- Distinguishes an interactive **challenge** (CAPTCHA / JS interstitial) from an outright block: a challenge stops the automated request and counts toward protection, but the mitigation is challenge-based and bypassable with a real browser or a CAPTCHA solver, so it is surfaced under its own `challenge` verdict (CLI breakdown line, Web UI 🧩 badge, Markdown report row, and a `challenged` field in the report stats).
- Recognises challenges from **Cloudflare**, **Vercel Firewall**, **DataDome**, **HUMAN (PerimeterX)**, **Kasada**, and CAPTCHA widgets (**Turnstile**, **reCAPTCHA**, **hCaptcha**, **Arkose Labs**, **Friendly Captcha**). Only challenge-specific signals set the verdict (`cf-mitigated: challenge`, `x-vercel-mitigated: challenge`, the vendors' interstitial pages on a 403/429/503). Vendor cookies, headers, and sensor scripts that also appear on normal responses identify the vendor but never mark a request as stopped.
- If the benign baseline request is challenged too, challenged probes are reported as inconclusive (`baselineNote: 'challenged_on_benign'`) instead of protected.

### Advanced Payloads & Encoding
- WAF Bypass Payloads — double encoding, unicode, mixed case, comment injection, polyglot payloads; when filtering by categories (Web UI / CLI `--categories`), expands selected categories with their mapped `ADVANCED_PAYLOADS` sets and the detected WAF vendor's evasion category (unfiltered scans include all 17 advanced sets by default).
- Enhanced Payloads — modern evasion techniques.
- Encoding Variations — URL, Unicode, HTML Entity, Hex, Octal, Base64 encoding with automatic combinations.
- WAF-specific bypasses for Cloudflare, AWS WAF, ModSecurity.

### 🎯 Origin Discovery (`origin-discover`, CLI only)
- The most common real-world WAF bypass is an origin server that still accepts traffic from anywhere. `waf-checker origin-discover example.com` looks for one.
- Collects candidate IPs passively: Certificate Transparency subdomains (crt.sh), common origin host names (`origin`, `direct`, `dev`, `staging`, `mail`…), MX hosts, and SPF `ip4:`/`ip6:` entries (`--names` adds your own).
- Drops the front-door IPs, published Cloudflare edge ranges and non-public addresses, then requests the home page from each candidate with the domain's Host header/SNI and compares the answer with the page served through the WAF: `ORIGIN` (same page — the WAF can be skipped), `responds` (different content), `edge` (CDN/WAF fingerprints) or no answer.
- Prints a ready `check … --origin-ip <ip> -k` command for each origin found; `--json` and `--fail-on-finding` for automation.
- **Web UI**: **🔎 Find origin IPs** under *Origin IP Override* runs the same search for the target's host (`GET /api/origin-discover?domain=…`) and offers *Use this IP* for each candidate. The Worker has no system resolver, so names are resolved over DNS-over-HTTPS (Cloudflare), and it is deliberately limited: at most 60 host names resolved, 15 IPs probed, 6 requests per client per hour (HTTP 429 beyond that). The CLI has none of these limits. The search runs for the host name of the target URL (for `app.example.com`, subdomains of that host); enter the apex domain to cover its siblings too. Direct probes use the same `cf.resolveOverride` mechanism as the Origin IP Override of `/api/check`.

### HTTP Protocol Manipulation
- HTTP Verb Tampering — test uncommon HTTP methods.
- Parameter Pollution — duplicate and split parameters across query/body.
- Content-Type Confusion — alternate content types to bypass rules.
- Request Smuggling headers.
- Host Header Injection variations.
- HTTP Method Override via headers (`X-HTTP-Method-Override`, etc.).

### Batch Testing
- Test multiple URLs at once.
- Configurable concurrency and delay between requests.
- Real-time progress tracking.

### 🔀 Regression Diffing (`--compare` / `--fail-on-regression`)
- Diff a scan against a previously saved JSON report to surface **new bypasses** (previously blocked, now not), **newly blocked** payloads, and added/removed tests.
- CI gate (`--fail-on-regression`) that fails only on *worsening* WAF posture, not on the full result list — ideal for catching managed-ruleset drift.

### 🔁 Fix Verification (`--retest`)
- After deploying virtual patches, replay **only the findings** from a previous JSON report instead of the whole scan: `waf-checker check <url> [same options] --retest previous.json`.
- Reports `Closed: N/M`, what is still open, and inconclusive results. Findings that the current options no longer plan (different categories, methods or payload options) are listed as *not retested*.
- Retests what `--patch` generates rules for: unblocked 200 responses, User-Agent / IP-header allow-list bypasses and open redirects. Add `--retest-include-misses` for unblocked 404/5xx results.
- Combine with `--fail-on-bypass` to keep CI red until every finding is closed.
- **Web UI**: after a scan, the **🔁 Retest open findings (N)** button in the export bar replays the same request (same options, same WAF variations) for only those findings and shows a Closed / Still open / Inconclusive summary above the retested rows. The exports then contain the retested results. The browser selection logic (`retest.js`) is checked against the core's in CI so the two cannot drift.

---

## Project Structure

The project is structured as an NPM Workspaces monorepo:

- [**`packages/core/`**](packages/core): The core security testing library, payloads definition, WAF fingerprinting signatures, and obfuscation encoders.
- [**`packages/worker/`**](packages/worker): Cloudflare Worker package serving the static HTML/JS Web UI and JSON API endpoints.
- [**`packages/cli/`**](packages/cli): Node.js command-line interface tool for executing audits directly from your terminal.

---

## Installation & Building

From the root directory, install dependencies and build all workspaces:

```bash
npm install
npm run build
```

---

## How to Run

### 1. Web Version (Cloudflare Worker)

To run the Worker dev server locally (requires Wrangler):

```bash
npm run dev:worker
```

The Web UI will be accessible at `http://localhost:8787` (or another port if 8787 is occupied).

To deploy the Worker to Cloudflare:
```bash
npm run deploy --workspace=packages/worker
```

The Worker needs the **Workers Paid** plan: scan and audit pages are sized for its 10,000 subrequests per request (`[limits] subrequests` in `wrangler.toml`, `WORKER_SUBREQUEST_LIMIT` in `packages/core/src/check.ts`). The Free plan allows only 50 external subrequests per request: one scan page with the User-Agent bypass test (on by default in the UI) or with redirects followed goes past that.

### 2. CLI Version (Node.js)

#### Install it as a global `waf-checker` command (recommended)

After `npm install && npm run build` at the repo root, link the CLI so it runs
from **any directory** — no `cd` into the repo and no long `node .../dist` paths:

```bash
# Expose `waf-checker` on your PATH from the built workspace
npm link --workspace @waf-checker/cli
# …now, from anywhere:
waf-checker --help
waf-checker check https://example.com

# Uninstall later with:
npm rm -g @waf-checker/cli
```

The published package bundles its code, so you can also install a packed build
globally without the repo: `npm pack --workspace @waf-checker/cli` then
`npm i -g ./waf-checker-cli-*.tgz`.

#### Shell completion (bash / zsh / fish)

`waf-checker completion <shell>` prints a completion script (omit `<shell>` to
auto-detect from `$SHELL`):

```bash
# bash
waf-checker completion bash | sudo tee /etc/bash_completion.d/waf-checker
# or, without root: echo 'source <(waf-checker completion bash)' >> ~/.bashrc

# zsh (into a directory on your $fpath)
waf-checker completion zsh > "${fpath[1]}/_waf-checker"

# fish
waf-checker completion fish > ~/.config/fish/completions/waf-checker.fish
```

#### Running without a global install

You can always invoke the built entrypoint directly:

```bash
# Print general CLI help and usage
node packages/cli/dist/index.js --help

# Print check command help (lists all methods, categories, and WAF vendors)
node packages/cli/dist/index.js check --help

# Discover detectable WAF vendors and payload categories (JSON for automation)
node packages/cli/dist/index.js list-wafs --json
node packages/cli/dist/index.js list-categories --json
```

#### WAF Detection
Detect the WAF vendor behind a target URL:
```bash
node packages/cli/dist/index.js detect <url>
```

#### Open Redirect detection
The regular scan's **Open Redirect** category (`check -c "Open Redirect"` or the sidebar checkbox) also requests these paths and marks any response that redirects to `evil.com`; `--fail-on-bypass` fails on them too. The dedicated command below adds same-site hop following and a custom canary host.

Probe path-based open redirects such as `https://example.com/%2fevil.com`: if the target answers with a redirect to `evil.com` (`Location: //evil.com`, `/\evil.com`, `https://evil.com/...` or a `Refresh` header), it is reported as vulnerable. Same-site hops (e.g. trailing-slash canonicalization) are followed; the off-site hop is never requested.
```bash
node packages/cli/dist/index.js open-redirect https://example.com
```
```bash
node packages/cli/dist/index.js open-redirect https://example.com --canary attacker.example --json --fail-on-finding
```

#### Vulnerability payload audit
Run an audit against a target URL:
```bash
# Default check (GET method, all payload categories)
node packages/cli/dist/index.js check https://example.com

# Custom check with specific methods, categories, and WAF evasion enabled
node packages/cli/dist/index.js check https://example.com -m GET,POST -c "SQL Injection,XSS" --auto-detect-waf --encoding-variations
```

#### Batch Audits
Run batch audits for a list of URLs defined in a file:
```bash
node packages/cli/dist/index.js batch targets.txt --concurrency 3
```

#### Generating Reports
Save audit results in **SARIF**, **JUnit XML**, **HTML**, **Markdown**, **CSV**, or **JSON** format:
```bash
# Generate SARIF report for GitHub Code Scanning
node packages/cli/dist/index.js check https://example.com -o results.sarif

# Generate JUnit XML for CI test reporting (GitHub Actions, GitLab CI, Jenkins)
node packages/cli/dist/index.js check https://example.com -o results.xml

# Generate interactive HTML report
node packages/cli/dist/index.js check https://example.com -o report.html

# Generate Markdown summary for CI
node packages/cli/dist/index.js check https://example.com -o summary.md
```
> The report format is deduced from the output file extension, or set explicitly with `-f, --format` (`json`, `csv`, `html`, `sarif`, `markdown`, `junit`). Each attack payload becomes a JUnit `<testcase>`; WAF bypasses are reported as `failure`s and transport/server errors as `error`s, so CI runners surface them directly.

#### 📑 SARIF & GitHub Code Scanning
SARIF 2.1.0 reports plug straight into GitHub Code Scanning (the **Security → Code scanning** tab) and any other SARIF viewer. Every WAF bypass becomes a result under a per-category rule (`WAF-SQL-INJECTION`, `WAF-XSS`, …), located at the target URL.

```bash
# Single target: one SARIF run
node packages/cli/dist/index.js check https://example.com --sarif-output waf-results.sarif

# Batch: one SARIF document with one run per target URL
node packages/cli/dist/index.js batch targets.txt --sarif-output waf-results.sarif
# (equivalent: -o waf-results.sarif, or -f sarif -o <path>)
```

- **Batch mode** writes a single file in which each successfully scanned target gets its own run with its own `automationDetails.id` (`waf-checker/<host[:port]><path>/`, e.g. `waf-checker/example.com/` or `waf-checker/example.com/api/`; targets that still collide get a `-2`, `-3`, ... suffix in file order) and its real scan start/end times, so GitHub tracks alerts per target. Targets that failed to scan are left out rather than written as an empty run, so a transient network error does not mark that target's open alerts as fixed.
- **Web UI**: after a scan finishes, the SARIF export button next to the other report downloads saves the same format for the current target.
- Target URLs are redacted in the report: credentials (`user:pass@`) and the `#fragment` are removed and every query parameter value is replaced with `REDACTED` (names are kept); scheme, host, port and path are kept. An unparsable URL is written as `urn:waf-checker:invalid-target-url`. Attack payloads are reported verbatim.
- JUnit XML is still single-target only (`check`).

#### CI/CD Integration & Protection Thresholds
Fail CI/CD pipelines when protection rate is below required threshold or when bypasses are detected:
```bash
# Fail if WAF protection rate is below 95%
node packages/cli/dist/index.js check https://example.com --threshold 95 -q

# Fail immediately on any detected bypass
node packages/cli/dist/index.js check https://example.com --fail-on-bypass -q
```

#### 🔀 Regression Diffing (Scan vs Scan)
WAF posture drifts over time — a vendor ships a managed-ruleset update, a CRS rule gets disabled, an origin change shifts a verdict. Instead of re-triaging the full result list every run, compare against a previously saved JSON report and gate CI on *worsening* only. A payload that was `blocked` in the baseline report and is no longer blocked counts as a regression; a payload newly blocked counts as an improvement. Matching is by `(category, method, evasion technique, payload)`, and network errors / origin-side blocks are treated as inconclusive so they never show up as false regressions.

```bash
# Save a known-good baseline report
node packages/cli/dist/index.js check https://example.com -f json -o baseline.json -q

# Later: diff the current scan against it and print regressions/improvements
node packages/cli/dist/index.js check https://example.com --compare baseline.json -q

# Fail CI only when a previously-blocked payload is no longer blocked
node packages/cli/dist/index.js check https://example.com --compare baseline.json --fail-on-regression -q
```

#### 🛡️ Virtual Patching & Auto-Remediation
Automatically generate ready-to-deploy firewall rules across all 11 supported platforms (`cloudflare`, `aws`, `gcp`, `azure`, `modsecurity`, `nginx`, `haproxy`, `caddy`, `apache`, `envoy`, `k8s`, or `all`):
```bash
# Generate and save Cloudflare Terraform rules during audit
node packages/cli/dist/index.js check https://example.com --patch cloudflare --patch-output ./cloudflare-patch.tf

# Generate GCP Cloud Armor gcloud commands and Terraform
node packages/cli/dist/index.js check https://example.com --patch gcp --patch-output ./cloud-armor.sh

# Generate Azure WAF rules with simulation (Log) mode
node packages/cli/dist/index.js check https://example.com --patch azure --patch-action simulate --patch-output ./azure-rules.json

# Generate HAProxy ACLs for haproxy.cfg
node packages/cli/dist/index.js check https://example.com --patch haproxy --patch-output ./haproxy-patches.cfg

# Generate Caddyfile named matchers
node packages/cli/dist/index.js check https://example.com --patch caddy --patch-output ./patches.caddyfile

# Generate Apache mod_rewrite rules for .htaccess
node packages/cli/dist/index.js check https://example.com --patch apache --patch-output ./patches.htaccess

# Generate Kubernetes Ingress YAML manifests
node packages/cli/dist/index.js check https://example.com --patch k8s --patch-output ./ingress-patch.yaml

# Generate patches for all vendors from a saved JSON audit report file
node packages/cli/dist/index.js patch audit-report.json --waf all --output ./patches/
```

#### 🐳 Local Docker & Staging Environment Testing (`--allow-local`)
By default, `waf-checker` strictly blocks private IP ranges (`127.0.0.1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) to prevent Server-Side Request Forgery (SSRF). When testing your own local Docker containers or staging servers, use `--allow-local`:
```bash
# Audit a local OWASP ModSecurity Docker container and run reverse engineering
node packages/cli/dist/index.js check http://127.0.0.1:8088/ --allow-local --reverse

# Audit a local Caddy or HAProxy reverse proxy and generate patches
node packages/cli/dist/index.js check http://127.0.0.1:8089/ --allow-local --patch caddy
```

#### 🧪 Automated Live Docker E2E Suite (`npm run test:e2e`)
Run end-to-end integration audits against live Docker containers (ModSecurity CRS, Caddy, HAProxy, NGINX, and Backend) in one command:
```bash
npm run test:e2e
```
See the complete [Local WAF Testing & E2E Validation Guide](docs/LOCAL_WAF_TESTING.md) for full benchmarks, architecture diagrams, and manual reproduction steps.

---

## 🚀 GitHub Action (CI/CD)

Integrate automated WAF security testing into your GitHub Actions workflow:

```yaml
name: WAF Security Audit

on:
  push:
    branches: [ main ]
  schedule:
    - cron: '0 0 * * 1' # Weekly audit

jobs:
  waf-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write # Required for SARIF upload
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run WAF Checker
        uses: SecH0us3/waf-checker@main
        with:
          target-url: 'https://staging.example.com'
          threshold: '95'
          enhanced: 'true'
          advanced: 'true'
          sarif-output: 'waf-results.sarif'
          html-output: 'waf-report.html'

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: 'waf-results.sarif'

      - name: Upload HTML Report Artifact
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: waf-audit-report
          path: waf-report.html
```

To audit several targets in one job, point the action at a batch file instead of `target-url`. The SARIF upload stays the same — the file contains one run per target:

```yaml
jobs:
  waf-batch-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write # Required for SARIF upload
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Run WAF Checker (batch)
        uses: SecH0us3/waf-checker@main
        with:
          batch-file: 'waf-targets.txt' # one URL per line, '#' for comments
          sarif-output: 'waf-results.sarif'

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: 'waf-results.sarif'
          # No `category:` here: each run already carries its own per-target automationDetails.id
```

### 3. Docker Version

You can run the CLI using Docker, either by pulling the pre-built image from GitHub Container Registry or by building it locally.

#### Using Pre-built Image (Recommended)

The pre-built Docker image is available on [GitHub Container Registry](https://github.com/SecH0us3/waf-checker/pkgs/container/waf-checker-cli) at `ghcr.io/sech0us3/waf-checker-cli`.

##### Pull the image
```bash
docker pull ghcr.io/sech0us3/waf-checker-cli:latest
```

##### Print help
```bash
docker run --rm ghcr.io/sech0us3/waf-checker-cli:latest --help
```

##### Run a check
```bash
docker run --rm -it ghcr.io/sech0us3/waf-checker-cli:latest check https://example.com
```

##### Run batch audits (mounting a local directory)
```bash
docker run --rm -it -v "$(pwd):/data" ghcr.io/sech0us3/waf-checker-cli:latest batch /data/targets.txt --concurrency 3
```

#### Building Locally

##### Build the image
```bash
docker build -t waf-checker-cli .
```

##### Print help
```bash
docker run --rm waf-checker-cli --help
```

##### Run a check
```bash
docker run --rm -it waf-checker-cli check https://example.com
```

##### Run batch audits (mounting a local directory)
```bash
docker run --rm -it -v "$(pwd):/data" waf-checker-cli batch /data/targets.txt --concurrency 3
```

---

## 🔌 API & Integration (for External Consumers & Fuzzers)

The Cloudflare Worker exposes a public REST API consumed by scanners and fuzzers (including [swazz](https://github.com/SecH0us3/swazz)). Full OpenAPI 3.1 specification is available in [`docs/openapi.yaml`](docs/openapi.yaml).

### Endpoints Overview

| Endpoint | Method | Description |
|---|---|---|
| `/api/waf-detect` | `GET` | Fingerprints WAF vendor, confidence score, and suggested bypasses. |
| `/api/open-redirect` | `GET` | Detects path-based open redirects (`/%2fevil.com` → `Location: //evil.com`). Optional `canary` host param. |
| `/api/check` | `GET`, `POST` | Probes target with attack payloads. Supports pagination & category filtering. |
| `/api/virtual-patch` | `POST` | Generates remediation rules for Cloudflare, AWS, ModSec, NGINX, Caddy, HAProxy, Coraza. |
| `/api/reverse-engineer` | `GET`, `POST` | Reverse engineers OWASP CRS rules, anomaly thresholds, and body limits. |
| `/api/audit` | `GET`, `POST` | **Unified audit**: executes detection, security checks, and virtual patches, usually in one request (see Audit Paging). |

### Key Integration Features

- **Pagination Envelope (`?envelope=1` or `?envelope=true`)**:
  Wrap results in a structured envelope with pagination metadata:
  ```json
  {
    "results": [...],
    "page": 0,
    "pageSize": 50,
    "total": 72,
    "hasMore": true
  }
  ```
  *(Omit `?envelope=1` to receive the default bare JSON array for backwards compatibility).*

- **Audit Paging (`/api/audit`)**:
  An audit returns everything in one response (`hasMore: false`) unless its plan exceeds what one Cloudflare Worker request's subrequest budget allows (1658 items). That covers no detected WAF (513 items) and every WAF's bypass variations up to Sophos (1321); a Qrator-protected target (2441 items) comes back over two pages, as does any audit where you pass a smaller `pageSize`. Responses carry `page`, `pageSize`, `total`, `hasMore` and `detectedWAF` (`""` if none was found). While `hasMore` is true, request `page=<page + 1>&detectedWAF=<detectedWAF>`; passing `detectedWAF` back skips re-detection (`detection` is then `null`) and keeps page boundaries stable. `patches` covers that response's results; for one bundle over several pages, `POST` the combined `results` to `/api/virtual-patch`.

- **Normalized Confidence (`/api/waf-detect`)**:
  Provides `confidencePercent` (0–100) alongside raw `confidence` and `confidenceThreshold` (`40`).

- **Per-Result Verdict & Block Flags**:
  Every `AuditResultItem` includes:
  - `blocked: boolean` — Whether the WAF intervened before reaching the origin.
  - `verdict: 'blocked' | 'challenge' | 'passed' | 'exposed'` — Distinct outcome differentiating a hard block (`blocked`), a bot-management challenge (`challenge` — CAPTCHA/JS interstitial, counted as protected but bypassable), a resource leak (`exposed`), and a coverage gap (`passed`).
  - `error: string | null` — Explicit error category on network drop (e.g. `'timeout'`, `'dns'`, `'connection_reset'`).

- **Self-Scan Refusal (HTTP 422)**:
  Refuses accidental self-scans targeting the service infrastructure with `{ "error": "self-scan refused", "code": "SELF_SCAN_REFUSED" }`.

- **Optional HTTP Exchange Snapshots (`?includeExchange=1` on `/api/check`)**:
  Defaults to `0` (omitted) to keep responses compact for `/api/audit`, cron monitoring, and the CLI. When set to `1`, each `AuditResultItem` and bypass hit includes a redacted `exchange` object (`request` and `response`, capped at `2048` body chars / `50` headers / `512` header value chars, with `bodyTruncated` / `headersTruncated` flags). `AuditResultItem.status` always stays the baseline request status. Note that `isValidTargetUrl` validates URL strings / IP literals rather than DNS resolution, so in an internal-network deployment a hostname resolving internally could return up to `2048` characters of response body with `includeExchange=1`.

---

## Testing

To run the workspace-wide test suite (utilizing Vitest):

```bash
npm test
```

---

Read my blog at [yoursec.substack.com](https://yoursec.substack.com/)
