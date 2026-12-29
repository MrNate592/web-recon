# webrecon

A web recon agent: give it a scoped target, it produces a structured map of
the attack surface (hosts, services, endpoints, leads) for downstream agents
or a human to work from. **It does not find or exploit vulnerabilities** --
it answers "what exists, what's it running, and what looks worth testing?"

A separate, optional tool, [investigate.py](investigate.py), can take that
map's `leads` and actively test them -- but that crosses into a distinct,
higher bar of authorization than the recon pipeline above. See
[Active investigation](#active-investigation-investigatepy----a-separate-higher-risk-tool)
below.

## Legal & ethical use

For **authorized** security testing only -- engagements you have explicit
written permission for, bug bounty programs whose rules you're following,
CTF competitions, or your own lab. Every tool invocation is checked against
an explicit scope allowlist in code before it runs (see
[webrecon/scope.py](webrecon/scope.py) and [webrecon/toolrunner.py](webrecon/toolrunner.py)),
but that check only enforces what *you* put in the scope file -- getting
authorization right is on you. `investigate.py` additionally requires
explicit, separate confirmation that *active* testing (not just mapping) is
authorized -- see its own section for why that's a bigger ask.

## Active investigation (investigate.py) -- a separate, higher-risk tool

Everything above this section maps attack surface and never touches a
vulnerability. `investigate.py` is the opposite: it reads a previous run's
`ReconResult` JSON (its `--out` file), takes the `leads` list, and spawns one
real multi-turn agentic loop per lead that actively sends requests to the
live target to confirm or refute it. This is active testing, not recon, and
is only appropriate when the engagement's authorization explicitly covers
exploitation/PoC confirmation, not just mapping and reporting.

It is deliberately **not** a pipeline stage -- `pipeline.py`, `cli.py`, and
the `ReconResult` contract are completely untouched. It has its own entry
point, its own output contract (`InvestigationReport`), and its own,
louder safety gating.

**Safety posture, enforced in code, not just prompted:**
- The model never gets raw network access. It gets exactly two tools that
  touch the network -- `http_request` (raw method/url/headers/body) and
  `test_injection` (deterministic XSS/SQLi payload probing, see below) --
  plus `submit_verdict`. Both network tools' *executors* -- not the model
  -- check every URL against the engagement's `Scope` before anything is
  sent ([webrecon/http_probe.py](webrecon/http_probe.py), shared by both).
  An out-of-scope URL is rejected with an observation; no request is made.
- Redirects are never auto-followed; a 3xx response comes back as-is so a
  follow-up hop is its own separately scope-checked call.
- Every response runs through the same `backoff.detect_block` the rest of
  the pipeline uses -- a detected WAF/rate-limit block ends that lead's
  investigation immediately with `needs_manual_review`.
- Hard per-lead caps on requests, turns, and wall-clock time
  (`WEBRECON_INVESTIGATE_*`, below) -- any one of them ends the loop.
- `test_injection` ([webrecon/injection.py](webrecon/injection.py)) sends
  a baseline request plus a handful of crafted XSS/SQLi payloads for one
  parameter and diffs each response against the baseline in code, instead
  of leaving the model to eyeball raw response text with nothing to
  compare against. It's additionally restricted to GET/POST -- PUT/PATCH/
  DELETE are rejected before any request is sent -- and every sub-request
  it makes counts against the *same* per-lead request budget as
  `http_request`, so it's never a free/uncounted way to probe. It only
  ever reports a *signal* (unescaped reflection, a DB error pattern
  match, a boolean-response-shape mismatch) -- never a confirmed finding
  by itself; the model still has to apply judgment and cite evidence in
  its verdict, same as with `http_request`.
- The system prompt instructs the model to prefer the least invasive
  request that still confirms the hypothesis, to never perform an action
  that would modify/delete real data or risk service disruption, and to
  stop and return `needs_manual_review` (describing what a human should
  try instead) rather than perform anything destructive autonomously.
  Unlike the four points above, this one is prompted behavior, not a
  code-enforced guarantee -- treat every `confirmed` verdict as something
  to spot-check, not blindly trust.

**Required flag, no env-var equivalent:** `--confirm-active-testing` must be
passed explicitly. Without it, the tool refuses to run -- before even
reading `--input`/`--scope` -- and this disclaimer always prints first:

```
================================================================================
WARNING: ACTIVE TESTING MODE
This tool sends real, live HTTP requests to the target(s) in scope, actively
attempting to confirm or exploit each lead -- this is NOT passive recon. Only
run this against a target you have explicit, confirmed authorization to
actively test, for exactly the leads/paths you intend to test.
================================================================================
```

**`--scope` is required**, and must be the *original* scope JSON from the
engagement (not reconstructed from the `ReconResult`, which only persists
`scope_domains` and would silently drop every exclusion and IP-range
scoping from the original authorization).

```bash
# Dry-run smoke test (no network, no Anthropic call) -- works on Windows:
WEBRECON_DRY_RUN=1 python investigate.py \
  --input fixtures/investigation_input_sample.json \
  --scope fixtures/scope.sample.json \
  --confirm-active-testing \
  --out output/investigation.json

# Real run, on the Linux VM, against specific high-priority leads only:
export ANTHROPIC_API_KEY=sk-ant-...
python investigate.py \
  --input output/result.json \
  --scope my_engagement_scope.json \
  --min-priority high \
  --confirm-active-testing \
  --out output/investigation.json
```

`--lead-id` (repeatable) and `--min-priority` combine with AND semantics --
both narrow the set investigated, not either/or.

| Variable | Default | Meaning |
|---|---|---|
| `WEBRECON_INVESTIGATE_MODEL` | `claude-sonnet-5-5` | Model used for the investigation loop -- its own setting, not shared with lead-gen's `WEBRECON_MODEL` |
| `WEBRECON_INVESTIGATE_MAX_REQUESTS_PER_LEAD` | `15` | Hard cap on real network requests per lead, shared across `http_request` calls and every sub-request a `test_injection` call sends (rejected out-of-scope attempts don't count) |
| `WEBRECON_INVESTIGATE_MAX_TURNS_PER_LEAD` | `25` | Hard cap on model turns per lead -- bounds cost even when the model isn't calling tools |
| `WEBRECON_INVESTIGATE_TIMEOUT_PER_LEAD` | `600` | Wall-clock cap per lead, in seconds, checked before every turn |
| `WEBRECON_INVESTIGATE_HTTP_TIMEOUT` | `15` | Seconds per individual request, for both `http_request` and each `test_injection` sub-request |
| `WEBRECON_INVESTIGATE_MAX_BODY_CHARS` | `4000` | Cap on response body text shown to the model per `http_request` call (`test_injection` doesn't use this -- it returns a structured signal summary, never a raw body excerpt) |

**`WEBRECON_LLM_BACKEND=claude_code` is not supported here** (a deliberate
v1 decision, not a bug): Claude Code CLI's headless mode has no equivalent of
"one custom scoped tool plus a real multi-turn tool-use loop" the way the
Anthropic SDK's `messages.create` provides -- its own built-in tools (Bash,
WebFetch) are either unrestricted shell access or don't give the raw
request/header/body control and `Scope` enforcement this tool needs for safe
active testing. `run_investigation()` raises immediately if the backend is
set to `claude_code`, even under `--dry-run`, rather than silently falling
back to the `api` backend.

## Status

Per-stage status against the full design:

| Stage | Status |
|---|---|
| Scope intake & validation | done |
| Asset discovery (subdomains, DNS, wildcard calibration, CDN guess) | done |
| Port scanning (naabu) | done -- see [webrecon/portscan.py](webrecon/portscan.py) |
| Service/web fingerprinting (httpx) | done |
| Crawling + JS endpoint parsing (katana) | done |
| robots.txt/sitemap.xml/.well-known/API-spec checks | done, with soft-404 calibration |
| Directory/file brute-forcing (ffuf) | done -- see [webrecon/bruteforce.py](webrecon/bruteforce.py) |
| Passive historical endpoint discovery (gau) | done -- see [webrecon/historical.py](webrecon/historical.py) |
| Broader external discovery, Shodan-like (uncover) | done -- see [webrecon/uncover.py](webrecon/uncover.py) |
| CVE correlation (vulnx) | done -- see [webrecon/cve.py](webrecon/cve.py) |
| Lead generation (LLM) | done -- sees hosts, services, and a capped endpoint sample |
| Screenshots | **not built yet** |
| WAF/rate-limit backoff (`blocked_events`) | done -- see [webrecon/backoff.py](webrecon/backoff.py) |

## Architecture

| Module | Job |
|---|---|
| [webrecon/scope.py](webrecon/scope.py) | Normalizes domains/wildcards/IP ranges/exclusions into an allowlist; every tool call is checked against this, not left to LLM judgment |
| [webrecon/toolrunner.py](webrecon/toolrunner.py) | Subprocess wrapper: scope check + a shared `RunBudget` (host count cap, wall-clock cap) before anything executes |
| [webrecon/backoff.py](webrecon/backoff.py) | WAF/rate-limit detection (`detect_block`) and a shared `BlockTracker`: once a host shows an unambiguous block signal, every later stage skips it instead of re-probing |
| [webrecon/discovery.py](webrecon/discovery.py) | Subdomain enumeration (subfinder + crt.sh), DNS resolution, wildcard-DNS calibration, rough CDN/hosting guess |
| [webrecon/portscan.py](webrecon/portscan.py) | Batches resolved hosts through naabu (TCP connect scan, top N ports), populates `Host.ports` -- the one stage that looks beyond HTTP(S) |
| [webrecon/fingerprint.py](webrecon/fingerprint.py) | Batches in-scope hosts through httpx, parses JSON into `Service` records |
| [webrecon/crawl.py](webrecon/crawl.py) | Crawls each live service with katana (`-jc` for JS-file endpoint parsing), parses JSONL into `Endpoint` records, drops anything the crawl wandered to that's out of scope |
| [webrecon/wellknown.py](webrecon/wellknown.py) | Plain stdlib HTTP GETs for robots.txt/sitemap.xml/.well-known/ and swagger/openapi/GraphQL paths against already-fingerprinted hosts, with soft-404 calibration per host, plus content-marker validation for API-spec-shaped paths (a 200 at `/openapi.json` only counts if the body actually looks like a spec) |
| [webrecon/bruteforce.py](webrecon/bruteforce.py) | Directory/file brute-forcing with ffuf (one invocation per service, `-ac` autocalibration for soft-404s), runs last so it benefits from blocks the earlier stages already found |
| [webrecon/historical.py](webrecon/historical.py) | Passive historical endpoint discovery with gau -- pulls archived URLs for in-scope hosts from Wayback/Common Crawl/OTX without ever touching the target itself, so it never consults `BlockTracker` |
| [webrecon/uncover.py](webrecon/uncover.py) | Broader external host/service discovery via ProjectDiscovery's `uncover` -- queries Shodan/Censys/FOFA/ZoomEye/etc (whichever engines have free-tier keys configured in `uncover`'s own `provider-config.yaml`) per apex domain and merges hits into the host list by name. Can surface hosts/IPs subfinder + DNS + crt.sh never would. Also a third-party-API-only stage, so it never consults `BlockTracker` either, and every hit is still filtered through `Scope` before being kept |
| [webrecon/cve.py](webrecon/cve.py) | CVE correlation via ProjectDiscovery's `vulnx` -- looks up each distinct fingerprinted product name (from `Service.tech`) against a public vulnerability database, anonymously, no API key needed. Matches by product name only (not a resolved CPE/version), so results are "known CVEs exist for this product" evidence attached to `TechItem.cves`, not confirmed vulnerable-version findings -- also feeds into the lead-gen summary with that caveat spelled out |
| [webrecon/leads.py](webrecon/leads.py) + [webrecon/llm_client.py](webrecon/llm_client.py) | Summarizes structured data (never raw tool output) and asks Claude for ranked, evidenced leads. Two interchangeable backends -- Anthropic API (forced tool-use) or Claude Code CLI headless mode (`--json-schema`) |
| [webrecon/pipeline.py](webrecon/pipeline.py) | Orchestrates the above in order, owns scope filtering between stages |
| [webrecon/models.py](webrecon/models.py) | The output contract (pydantic) |
| [webrecon/preflight.py](webrecon/preflight.py) | Startup check: confirms subfinder/httpx/naabu/katana/ffuf/gau/uncover/vulnx are all on PATH and not PATH-shadowed, before the run spends time finding out stage by stage. Diagnostic only, skipped under `--dry-run` |
| [webrecon/report.py](webrecon/report.py) | Formats a human-readable terminal rundown of a `ReconResult` (hosts, notable CVEs flagged by CISA KEV/public PoC, leads by priority) -- printed by `cli.py` after a run, in addition to the JSON output file, not instead of it |
| [webrecon/cli.py](webrecon/cli.py) | Entry point |

Deterministic code owns enumeration, resolution, probing, parsing, dedup,
and every scope/rate check. The only LLM call is lead generation.

## The output contract

```json
{
  "hosts": [{"name": "", "ips": [], "cdn": "", "ports": [], "wildcard_dns": false, "source": "subfinder+crtsh|uncover"}],
  "services": [{"host": "", "url": "", "status": 200, "title": "", "tech": [{"name": "", "version": "", "cves": [{"id": "", "severity": "", "cvss_score": 0.0, "is_kev": false, "has_poc": false, "summary": ""}]}], "headers": {}, "source": ""}],
  "endpoints": [{"url": "", "method": "GET", "params": [], "auth_required": null, "source": "crawl|js|spec|bruteforce|historical"}],
  "leads": [{"id": "", "target": "", "hypothesis": "", "evidence": [], "priority": "low|medium|high|critical", "suggested_agent": null}],
  "meta": {"started_at": 0, "finished_at": 0, "dry_run": false, "errors": [], "blocked_events": []}
}
```

## Dev workflow: Windows now, Linux VM for real runs

subfinder/httpx are Linux-native CLI tools this dev box doesn't have. The
pipeline runs in two modes so you're not blocked on that:

- **`--dry-run`** (or `WEBRECON_DRY_RUN=1`): every stage that would shell out
  or hit the network instead loads canned JSON from [fixtures/](fixtures/)
  through the *same* parsing code the real path uses. This validates scope
  filtering, data flow, and the output contract shape right here on Windows.
- **Real mode**: on the Linux VM, with `subfinder` and `httpx` (ProjectDiscovery
  tools) installed and on `PATH`.

```powershell
# On Windows, right now:
pip install -r requirements.txt
$env:WEBRECON_DRY_RUN = "1"
python main.py --scope fixtures/scope.sample.json --out output/result.json --skip-leads
```

On the Linux VM, after installing subfinder/httpx/etc. (see
[Setup](#setup) below) and `pip install -r requirements.txt`, a real run
needs one of two lead-generation backends -- pick whichever you're
already paying for:

```bash
# Option A: Anthropic API backend (default, token-billed)
export ANTHROPIC_API_KEY=sk-ant-...
python main.py --scope my_engagement_scope.json --out output/result.json

# Option B: Claude Code CLI backend (subscription-billed, no API key)
claude auth login   # once, if you haven't already
export WEBRECON_LLM_BACKEND=claude_code
python main.py --scope my_engagement_scope.json --out output/result.json
```

Both produce the exact same output contract -- the backend only changes
how the one LLM call (lead generation) is billed and made. See
[Configuration](#configuration) below for every `WEBRECON_CLI_*`/
`WEBRECON_MODEL`-style knob either backend accepts.

`--skip-leads` skips lead generation entirely (no Anthropic API call, no
`claude` CLI call either) when you just want to smoke-test discovery/
fingerprinting without needing either backend configured:

```bash
python main.py --scope my_engagement_scope.json --out output/result.json --skip-leads
```

Every run prints a short human-readable rundown to stdout after the counts
line -- hosts found, any CVEs correlated against fingerprinted tech (CISA
KEV/public-PoC ones flagged), and leads by priority -- in addition to the
full JSON file, not instead of it:

```
hosts=6 services=4 leads=2 errors=0 -> output/result.json

Hosts (6):
  - www.example.com (93.184.216.34) ports: 80, 443
  - admin.example.com (203.0.113.30) ports: 22, 443, 27017 cdn: Cloudflare
  ...

Known CVEs by product name (not version-confirmed -- see README):
  - staging.example.com -- Apache:2.4.41: CVE-2021-41773 [CISA KEV, PoC public]
  ...

Leads (2):
  [CRITICAL] https://admin.example.com/admin/reset-all -- ...
  [HIGH    ] https://api.example.com/v1/users -- ...
```

## Scope file format

```json
{
  "domains": ["example.com", "*.example.com"],
  "ip_ranges": ["203.0.113.0/24"],
  "exclude_domains": ["staging-internal.example.com"],
  "exclude_ip_ranges": []
}
```

`*.example.com` matches the apex and all subdomains. Exclusions always win
over inclusions.

## Configuration

All optional, read from the environment -- see [webrecon/config.py](webrecon/config.py):

| Variable | Default | Meaning |
|---|---|---|
| `WEBRECON_DRY_RUN` | `false` | Use fixtures instead of real tools/network |
| `WEBRECON_SUBFINDER_BIN` / `WEBRECON_HTTPX_BIN` / `WEBRECON_NAABU_BIN` / `WEBRECON_KATANA_BIN` | bare name | Binary path if not on `PATH` |
| `WEBRECON_TOOL_TIMEOUT` | `120` | Seconds per external tool invocation (subfinder, httpx) |
| `WEBRECON_MAX_HOSTS` | `200` | Hard cap on distinct hosts touched in one run |
| `WEBRECON_MAX_WALL_CLOCK` | `1800` | Hard cap on total run time (seconds) |
| `WEBRECON_PORTSCAN_TOP_PORTS` | `100` | naabu's `-top-ports` -- scans only the top N most common ports, not a full 1-65535 sweep |
| `WEBRECON_PORTSCAN_TIMEOUT` | `120` | Hard wall-clock cap on the whole naabu invocation, enforced by the OS `timeout` coreutil |
| `WEBRECON_PORTSCAN_RATE_LIMIT` | `150` | naabu's `-rate` (packets/sec) -- deliberately conservative, since this is the one stage that isn't HTTP-shaped |
| `WEBRECON_PORTSCAN_CONCURRENCY` | `25` | naabu's `-c` (hosts scanned concurrently) |
| `WEBRECON_CRAWL_DEPTH` | `1` | katana's `-depth` (kept shallow by default -- a few real sites at depth 2+ can enqueue a huge crawl frontier before any time/rate limit catches up) |
| `WEBRECON_CRAWL_TIMEOUT` | `180` | Hard wall-clock cap on the whole katana invocation, enforced by the OS `timeout` coreutil (not just katana's own `-crawl-duration`, which has been observed to not actually stop things in time) |
| `WEBRECON_CRAWL_CONCURRENCY` | `10` | katana's `-concurrency` (requests per domain) |
| `WEBRECON_CRAWL_PARALLELISM` | `5` | katana's `-parallelism` (domains crawled at once) |
| `WEBRECON_CRAWL_RATE_LIMIT` | `50` | katana's `-rate-limit` (requests/sec) |
| `WEBRECON_MAX_ENDPOINTS` | `2000` | Hard cap on total endpoints kept from a crawl |
| `WEBRECON_WELLKNOWN_TIMEOUT` | `8` | Seconds per well-known/API-spec probe request |
| `WEBRECON_WELLKNOWN_CONCURRENCY` | `10` | Parallel well-known/API-spec probe requests (was fully sequential -- one host's 17 requests at a time -- which made this stage look hung on targets with many live services) |
| `WEBRECON_BLOCK_GIVEUP_AFTER` | `1` | Detected WAF/rate-limit blocks on a host (across fingerprint/wellknown/crawl/bruteforce combined) before every later stage skips that host entirely |
| `WEBRECON_FFUF_BIN` | `ffuf` | Binary path if not on `PATH` |
| `WEBRECON_BRUTEFORCE_WORDLIST` | bundled `wordlists/common.txt` (~90 entries) | Path to the wordlist ffuf fuzzes -- point this at SecLists or similar for a bigger run |
| `WEBRECON_BRUTEFORCE_TIMEOUT` | `90` | Hard wall-clock cap per host, enforced by the OS `timeout` coreutil (same backstop as crawling) |
| `WEBRECON_BRUTEFORCE_THREADS` | `20` | ffuf's `-t` |
| `WEBRECON_BRUTEFORCE_RATE_LIMIT` | `50` | ffuf's `-rate` (requests/sec) |
| `WEBRECON_GAU_BIN` | `gau` | Binary path if not on `PATH` |
| `WEBRECON_HISTORICAL_TIMEOUT` | `120` | Hard wall-clock cap on the whole gau invocation, enforced by the OS `timeout` coreutil |
| `WEBRECON_HISTORICAL_CONCURRENCY` | `5` | gau's `--threads` -- kept low out of courtesy to the archive providers (Wayback/Common Crawl/OTX), not the target, since this stage never sends the target a request |
| `WEBRECON_HISTORICAL_MAX_URLS_PER_HOST` | `300` | Cap on archived URLs kept per host -- a long-lived site can have archive history numbering in the tens of thousands |
| `WEBRECON_UNCOVER_BIN` | `uncover` | Binary path if not on `PATH` |
| `WEBRECON_UNCOVER_QUERY_TEMPLATE` | `hostname:"{domain}"` | Query string passed to `uncover -query`, one per apex domain -- syntax/field names vary by which engine ends up answering, so verify against your own `provider-config.yaml` |
| `WEBRECON_UNCOVER_ENGINES` | *(uncover's own default set)* | `uncover -engine` -- comma-separated (e.g. `shodan,censys`) to restrict to specific configured providers |
| `WEBRECON_UNCOVER_LIMIT` | `50` | Results kept per apex domain -- free tiers on most engines are strict, so this is deliberately conservative |
| `WEBRECON_UNCOVER_TIMEOUT` | `120` | Hard wall-clock cap on the whole uncover invocation, enforced by the OS `timeout` coreutil |
| `WEBRECON_UNCOVER_HTTP_TIMEOUT` | `15` | uncover's own `-timeout` for its calls to the search-engine APIs |
| `WEBRECON_VULNX_BIN` | `vulnx` | Binary path if not on `PATH` |
| `WEBRECON_CVE_LIMIT_PER_PRODUCT` | `25` | CVEs kept per distinct fingerprinted product name |
| `WEBRECON_CVE_TIMEOUT` | `60` | Hard wall-clock cap per product query, enforced by the OS `timeout` coreutil |
| `WEBRECON_CVE_HTTP_TIMEOUT` | `30` | vulnx's own `--timeout` for its call to the SecurityContext API |
| `WEBRECON_LLM_BACKEND` | `api` | `api` (Anthropic API, token-billed) or `claude_code` (Claude Code CLI, subscription-billed) |
| `WEBRECON_MODEL` | `claude-sonnet-5-5` | Model used for lead generation, `api` backend |
| `WEBRECON_MAX_LEADS` | `20` | Cap on leads requested per run |
| `WEBRECON_MAX_ENDPOINTS_IN_SUMMARY` | `100` | Cap on endpoints sent to the LLM (model still sees the true total count) |
| `ANTHROPIC_API_KEY` | -- | Required for the `api` backend, unless `--skip-leads` |
| **`claude_code` backend** | | |
| `WEBRECON_CLAUDE_BIN` | `claude` | Path to the Claude Code CLI binary, if not on `PATH` |
| `WEBRECON_CLI_MODEL` | `sonnet` | Model alias passed to `claude --model` |
| `WEBRECON_CLI_TIMEOUT` | `300` | Seconds to wait for one `claude -p` call |
| `WEBRECON_CLI_MAX_BUDGET_USD` | *(no cap)* | Passed through as `claude`'s `--max-budget-usd` |

With `WEBRECON_LLM_BACKEND=claude_code`, lead generation shells out to
`claude -p` with `--json-schema` (structured output), `--tools ""` (no
file/bash/web access -- it's a pure reasoning call over data you already
collected) and `--output-format json`, reading the response's
`structured_output` field. Requires Claude Code installed and logged in
(`claude auth login`); no `ANTHROPIC_API_KEY` needed. Billed against your
Claude Code subscription's usage limits instead of pay-per-token credits.

## Setup

```bash
pip install -r requirements.txt
pytest   # scope/parsing/dry-run-pipeline tests, no network or Linux tools needed
```

On the Linux VM, also install the ProjectDiscovery tools before a real run:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
```

naabu's connect scan (the default here, no root needed) links against `libpcap` for
packet capture even though it doesn't need raw sockets to send; install the dev
package first if the build fails: `sudo apt install libpcap-dev`.

ffuf (for brute-forcing) is a separate project, commonly already on Kali:

```bash
sudo apt install ffuf   # or: go install github.com/ffuf/ffuf/v2@latest
```

gau (for passive historical endpoint discovery) is also a separate project:

```bash
go install github.com/lc/gau/v2/cmd/gau@latest
```

uncover (for broader external discovery against Shodan/Censys/FOFA/etc) is
also separate, and needs at least one provider's free-tier API key in its
own config file before it finds anything:

```bash
go install github.com/projectdiscovery/uncover/cmd/uncover@latest
# then add free-tier keys to ~/.config/uncover/provider-config.yaml
# (Shodan and Censys both offer one -- see https://github.com/projectdiscovery/uncover#post-installation-instructions)
```

Without any keys configured, `uncover` just returns nothing for every
query -- webrecon doesn't treat that as an error, since it's a legitimate
"no provider configured" state, not a failure.

vulnx (for CVE correlation) is also separate, and -- unlike uncover --
needs no API key or config file at all, since its calls to SecurityContext
are anonymous:

```bash
go install github.com/projectdiscovery/vulnx/cmd/vulnx@latest
```

Note: `vulnx` is ProjectDiscovery's current tool for this; it replaced the
now-deprecated `cvemap`. If a future release changes its CLI flags or JSON
shape, `webrecon/cve.py`'s parsing (`_parse_cve_item`) is written
defensively (several fallback field names per value) but isn't a
substitute for checking `vulnx search --product nginx --json --limit 1`
against whatever version you actually installed.

If `httpx`/`katana` on `PATH` turn out to be shadowed by a different tool of
the same name (seen in practice with the Python `httpx` HTTP client), set
`WEBRECON_HTTPX_BIN`/`WEBRECON_KATANA_BIN` to the full path
(`$(go env GOPATH)/bin/httpx` etc.) -- both get verified at runtime via
`-version` output and fail with a clear message instead of a cryptic one if
the wrong binary answers.

Every real (non-`--dry-run`) invocation of `main.py` runs a preflight check
([webrecon/preflight.py](webrecon/preflight.py)) before the pipeline starts,
printing which of subfinder/httpx/naabu/katana/ffuf/gau/uncover/vulnx are on `PATH` and,
for the ones another stage already signature-checks, whether the binary
that answers to that name actually looks like the real tool:

```
[+   2.1s] checking external tool dependencies...
[+   2.1s]   [missing] subfinder  (asset discovery) -- not on PATH, that stage will be skipped
[+   2.1s]   [bad sig] httpx      (service fingerprinting) -- found at ..., but doesn't look like the real httpx -- that stage will be skipped
[+   2.1s]   [ok]      naabu      (port scanning)
...
```

This is purely diagnostic -- it never blocks the run, since every stage
already skips itself gracefully when its tool is missing or misidentified
(that's the whole point of per-stage checks). It just surfaces which stages
are about to be skipped before the run spends time getting there, instead
of only finding out from the error list at the end.

## Known pitfalls this build accounts for (and what's still manual)

- **Wildcard DNS**: calibrated per-apex with a random nonexistent-subdomain
  probe; matching hosts are flagged `wildcard_dns` and skipped by
  fingerprinting rather than silently trusted.
- **Soft 404s**: the well-known/API-spec stage calibrates per-host too --
  a random nonexistent path is probed first, and a real path only counts
  as present if its status differs from that baseline, or its body size
  differs meaningfully when the status matches (a site serving an
  identical generic page for any unknown path would otherwise make every
  probe look like a hit). For API-spec-shaped paths specifically
  (`openapi.json`, `swagger.json`, `/graphql`, etc.) that's still not
  enough -- a 200 with a body that *differs* from the baseline isn't proof
  it's actually a spec (a generic SPA shell or custom error page differs
  from a 404 too, but isn't an exposed API spec). Those paths also require
  a recognizable marker string (`"openapi"`, `"swagger"`, `"graphql"`,
  etc.) in the response body before being counted as present.
- **Passive discovery blind spots**: subfinder + crt.sh only find what's
  been certificate-transparency-logged or DNS-enumerable, which misses
  hosts/IPs that were never issued a cert under the scoped domain. The
  `uncover` stage covers some of that gap by querying third-party
  search-engine indexes (Shodan/Censys/etc) instead, but it's only as
  complete as whichever engines have free-tier keys configured, and its
  query syntax/field names aren't standardized across engines -- the
  default `hostname:"{domain}"` template may need adjusting per engine.
- **CVE correlation is product-name matching, not version matching**: the
  `cve.py` stage (via `vulnx`) looks up each fingerprinted product name
  (e.g. `"nginx"`) and attaches every CVE found to every `TechItem` with
  that name, regardless of the specific version httpx detected. `vulnx`
  itself *can* filter by exact CPE/version, but that needs a reliable
  vendor/product-slug mapping per tech name that this build doesn't have.
  Treat `TechItem.cves` as "this product has known CVEs, go check the
  version" evidence, not a confirmed finding -- the lead-gen summary spells
  this caveat out explicitly so the LLM doesn't overstate it either.
- **Scope drift**: every candidate name is checked against the allowlist
  *before* DNS resolution and again before fingerprinting, and every crawled
  URL is checked again before being kept -- a crawl following a link to a
  third-party asset (CDN, tracker, ad network) gets silently dropped rather
  than quietly expanding the run's footprint.
- **Output flooding**: lead generation only ever sees a summarized dict
  (host/service fields, plus a capped endpoint sample with the true total
  count alongside it), never raw tool stdout.
- **Runaway loops**: `RunBudget` caps distinct hosts and total wall-clock
  time across the whole run (shared across discovery, port scanning,
  fingerprinting, crawling, brute-forcing, historical lookups, uncover,
  and CVE correlation); `WEBRECON_MAX_ENDPOINTS`
  caps total endpoints kept per stage, and actually stops the katana/ffuf
  process early once hit rather than only truncating a list after the
  fact. Crawling defaults to a shallow depth and low parallelism (a few
  real sites at depth 2+ can enqueue an enormous crawl frontier before any
  cooperative limit catches up), is wrapped with the `timeout` coreutil
  (`toolrunner.harden_with_os_timeout`) as a hard, OS-level kill at
  `WEBRECON_CRAWL_TIMEOUT`/`WEBRECON_BRUTEFORCE_TIMEOUT`/`WEBRECON_PORTSCAN_TIMEOUT`
  (a tool's own cooperative duration flag, and even Python's
  `subprocess.run(timeout=...)`, have both been observed to not fire in
  time once the system is thrashing under memory pressure), and streams
  katana's/naabu's JSONL output line-by-line instead of buffering it all
  in memory (a wide `-jc` crawl can produce far more output than fits as
  one decoded string -- this hit a real `MemoryError` before the fix).
  Port scanning additionally defaults to the top 100 ports and a
  conservative rate limit rather than a full sweep, since it's the one
  stage that isn't HTTP-shaped and a full 1-65535 scan would be the
  loudest, least "quiet recon"-like thing this tool does. Historical
  lookups cap how many archived URLs are kept per host
  (`WEBRECON_HISTORICAL_MAX_URLS_PER_HOST`), since a long-lived site's
  archive history can run into the tens of thousands of URLs.
- **WAF/rate limiting**: a shared `BlockTracker` ([webrecon/backoff.py](webrecon/backoff.py))
  sees every fingerprint/wellknown/crawl/bruteforce response. `detect_block`
  flags an unambiguous 429, or a 403 carrying a known WAF fingerprint
  (Cloudflare, Sucuri, Akamai, Incapsula header/title markers) --
  deliberately *not* a bare 403 with no WAF signal, since that's an
  ordinary access-controlled endpoint (`Endpoint.auth_required` already
  covers it), and flagging every 403 would drown real blocks in noise. The
  first detected block on a host (`WEBRECON_BLOCK_GIVEUP_AFTER`, default 1)
  marks it to be skipped by every later stage instead of re-probing, and
  every detection is recorded as a `BlockedEvent` in `meta.blocked_events`.
  Brute-forcing is the one stage that can act on a block immediately
  instead of only protecting later stages, since ffuf runs one host per
  invocation -- a detected block kills that specific ffuf process on the
  spot. Caveat: fingerprint and crawl each run as one external-tool
  invocation across all their hosts, so a block detected mid-run there can
  only prevent *later* stages/hosts, not abort the in-flight httpx/katana
  call that found it. Port scanning doesn't participate in detection (a
  TCP connect/SYN probe has no HTTP status code to read a WAF signal
  from), but it does respect `should_skip` for consistency -- moot today
  since it's the first network-touching stage in pipeline order, so
  nothing has blocked anything yet by the time it runs. Historical
  endpoint discovery doesn't participate at all, and deliberately has no
  `BlockTracker` parameter -- it never sends the target a request (it
  only queries third-party archives about it), so a target-side block
  has nothing to do with whether an archive lookup should happen.
- **Authenticated surface**: out of scope for v1, as called out in the spec.

## Next up (not yet built)

Screenshots are the only stage left unbuilt from the original spec. Also
open: the crawl endpoint budget is global across all seeds in one katana
invocation, not per-host, so one link-heavy site could starve smaller ones
of crawl coverage. Both slot into the existing contract without a schema
change.

Also worth considering, not yet built: subdomain takeover detection (a
dangling CNAME pointing at an unclaimed cloud resource is pure recon --
identifying it needs no exploitation) and tagging `Host.ports` entries
beyond "open" with a best-guess service name (naabu's own `-tls`/service
heuristics would need a signature check first, same as every other
ProjectDiscovery tool here).

`investigate.py`'s `test_injection` tool (see [webrecon/injection.py](webrecon/injection.py))
covers XSS and SQL injection signal detection. The same payload-craft +
baseline-diff scaffold could extend to other injection classes later --
command injection, SSTI, path traversal -- but that's not built now.
