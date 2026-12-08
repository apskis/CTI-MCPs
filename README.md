# CTI-MCPs

**Threat intelligence tools for Claude Desktop.**

CTI-MCPs gives Claude direct access to your security team's threat intelligence
platforms — Shodan, NVD, Intel 471, Claroty xDome, Rapid7, Splunk ES, CrowdStrike
Falcon, ThreatQ, Joe Sandbox, Hybrid Analysis, and ICS-CERT, plus a local Z3 solver for formal proofs — through the Model Context Protocol (MCP). Instead
of context-switching between a dozen browser tabs, you ask Claude a question and it
pulls live data from the right source.

## What problem does this solve?

CTI analysts spend most of their time doing lookups: checking if an advisory's CVEs
hit your OT estate, pulling IOCs from a report and running them through enrichment,
or triaging alerts across multiple vendor portals. Each lookup is 30 seconds of
clicking but only 2 seconds of actual thinking.

CTI-MCPs eliminates the clicking. Claude can now:

- Look up a CVE across NVD, Claroty, and Rapid7 in one prompt
- Enrich indicators (IPs, domains, hashes) against multiple sources
- Search Shodan for exposed assets matching a campaign's infrastructure
- Query Splunk ES and CrowdStrike Falcon for detection context
- Pull ICS advisories and correlate them with your xDome device inventory
- Check ThreatQ for existing indicator intelligence before duplicating work
- Prove whether detection logic, time windows or rule sets can miss a case, using a local Z3 solver

Each vendor runs as its own MCP server process. If one vendor's API is down, the
others keep working. You can enable/disable individual vendors in your config.

## What is MCP?

The **Model Context Protocol** (MCP) is a standard that lets AI assistants like
Claude call external tools. An MCP server exposes a set of functions (tools) over
a local JSON-RPC transport. When you ask Claude a question, it reads the tool
descriptions, decides which ones are relevant, calls them, and uses the results
to compose its answer.

In practical terms: each `.py` server in this repo is a small program that Claude
Desktop launches in the background. It stays running, waits for Claude to invoke
one of its tools, calls the vendor API, and returns structured data back to Claude.
You never interact with these servers directly — Claude does.

### Why MCP matters for CTI

Traditional CTI workflows require the analyst to be the integration layer: copy an
IP from a report, paste it into Shodan, read the result, then paste it into
ThreatQ, then paste it into Splunk. MCP moves that integration into Claude itself.
The analyst describes *what they want to know* and Claude handles the *how* — which
tools to call, in what order, and how to synthesize the results.

This changes CTI work from **tool operation** (clicking through UIs) to **analysis
direction** (telling Claude what question to answer), which is where human judgment
actually adds value.

## Quick start

### Prerequisites

- **Windows 10/11** with PowerShell
- **Python 3.11+** and [uv](https://docs.astral.sh/uv/)
- **Node.js 18+** (for the Splunk `mcp-remote` proxy)
- **Azure CLI** — run `az login` once (for Key Vault credential resolution)
- **Claude Desktop** installed

### 1. Clone and install dependencies

```powershell
cd C:\Users\<user>\projects
git clone <repo-url> CTI-MCPs
cd CTI-MCPs
uv sync
```

### 2. Configure Claude Desktop

The config file lives at:

```
%APPDATA%\Claude\claude_desktop_config.json
```

Copy the MCP server entries from `claude_desktop_config.reference.json` in this
repo into your config file's `"mcpServers"` block. Adjust the `--directory` path
if you cloned somewhere other than `C:\Users\<user>\projects\CTI-MCPs`.

After editing, fully quit Claude Desktop (right-click tray icon > Quit), then
relaunch.

### 3. Verify

Open Claude Desktop and ask:

> "What tools do you have for threat intelligence?"

Claude should list the vendor tools. Then try a real query:

> "Look up CVE-2024-3400 — what's the CVSS, is it known-exploited, and do we have
> any affected devices in Claroty?"

---

## CTI workflows by MCP server

Each server maps to a specific phase of the intelligence cycle. Here's how they
fit together in real analyst workflows:

### Triage an advisory or CVE disclosure

1. **nvd** — Get the CVSS score, vector, and affected products
2. **claroty** — Check if any OT/IoT assets in your environment run the affected product
3. **rapid7** — Check if any IT assets are vulnerable
4. **ics-advisories** — Pull the original ICS-CERT advisory for OT context
5. **intel471** — Check if threat actors are actively exploiting it

*Example prompt:* "CISA just published an advisory for CVE-2024-3400. What's the
severity, do we have any exposed assets, and is there active exploitation?"

### Enrich indicators from a threat report

1. **enrich** — Quick multi-source reputation check on an IP/domain/hash
2. **shodan** — Deep-dive on an IP's exposed services and hosting
3. **joesandbox** / **hybrid-analysis** — Search prior sandbox runs for a hash or URL before detonating
4. **threatq** — Check if the indicator already exists in your TIP
5. **intel471** — Check underground/criminal forum mentions
6. **falcon-mcp** — Search your endpoints for the indicator
7. **splunk-mcp-server** — Search SIEM logs for historical hits

*Example prompt:* "Here are 5 IPs from the Volt Typhoon report. Enrich them, check
if we've seen any in Splunk or Falcon, and tell me which ones are new to ThreatQ."

### Threat hunt scoping

1. **shodan** — Find internet-facing infrastructure matching a campaign fingerprint
2. **claroty** — Inventory OT devices by vendor/model/Purdue level for hunt targeting
3. **splunk-mcp-server** — Run SPL queries to look for behavioral indicators
4. **falcon-mcp** — Query endpoint telemetry for TTP-based detections

*Example prompt:* "I'm building a hunt package for FrostyGoop. Find any Modbus
devices in Claroty at Purdue Level 1-2, then check Splunk for unusual Modbus
traffic from IT-range source IPs in the last 30 days."

### Incident triage

1. **falcon-mcp** — Pull detections and host context for the affected endpoint
2. **splunk-mcp-server** — Correlate with SIEM notables and raw logs
3. **enrich** / **shodan** — Check C2 IPs for reputation and hosting info
4. **threatq** — See if the IOCs match known campaigns
5. **intel471** — Check if the malware family or actor has been reported

*Example prompt:* "We have a Falcon detection for Cobalt Strike on HOST-1234. Pull
the detection details, check the callback IP against Shodan and ThreatQ, and see
if Intel 471 has reporting on the infrastructure."

### Prove detection logic before it ships

1. **z3** — Prove a correlation search cannot miss events at a time bucket boundary
2. **z3** — Check that a Sigma rule and its SPL translation fire on the same events
3. **z3** — Find the conflicting pair in a set of allow, deny or suppression rules
4. **splunk-mcp-server** — Run the corrected search once the proof passes

*Example prompt:* "My SPL uses `bin _time span=15m` to find two events within 15
minutes. Use Z3 to prove whether it can miss a pair, and give me a counterexample
if it can."

---

## Architecture

```
Claude Desktop
  ├── shodan_server.py        (Shodan host/search)
  ├── nvd_server.py           (NVD CVE lookup)
  ├── intel471_server.py      (Intel 471 indicators/reports/alerts)
  ├── claroty_server.py       (Claroty xDome devices/vulns)
  ├── rapid7_server.py        (Rapid7 InsightVM asset queries)
  ├── ics_server.py           (ICS-CERT advisories via RapidAPI)
  ├── threatq_server.py       (ThreatQ indicator/event search)
  ├── enrich_server.py        (Multi-source indicator enrichment)
  ├── umbrella_server.py      (Cisco Umbrella Investigate)
  ├── urlscan_server.py       (urlscan.io URL reputation / scans)
  ├── joesandbox_server.py    (Joe Sandbox malware / URL analysis)
  ├── hybridanalysis_server.py (Hybrid Analysis / Falcon Sandbox)
  ├── z3_server.py            (Z3 SMT solver proofs, local only)
  ├── falcon_launcher.py      (CrowdStrike Falcon via falcon-mcp)
  └── splunk_launcher.py      (Splunk ES via mcp-remote proxy)
```

Each server is a standalone Python process using [FastMCP](https://github.com/jlowin/fastmcp).
The two launchers wrap third-party MCP servers (`falcon-mcp` and `mcp-remote`)
with Key Vault credential injection.

---

## Servers

### shodan — Internet-facing asset intelligence

**Server:** `shodan_server.py` | **Tools:** `shodan_host`, `shodan_search`

Queries Shodan's internet-wide scan database. Use when you need to determine
whether an IP is internet-facing, what services/ports it exposes, what SSL certs
it presents, or to find infrastructure matching a campaign's fingerprint (e.g.
"find all hosts running this specific JNDI exploit callback server"). Essential
for attack surface validation and threat hunt infrastructure pivoting.

---

### nvd — Vulnerability reference data

**Server:** `nvd_server.py` | **Tools:** `nvd_cve`, `nvd_search`

Queries NIST's National Vulnerability Database. Use for authoritative CVE details:
CVSS scores, vector strings, affected product/version ranges, CWE classification,
and reference links. The starting point whenever an advisory drops and you need
to assess severity and scope before checking internal exposure.

---

### intel471 — Adversary intelligence

**Server:** `intel471_server.py` | **Tools:** `intel471_search_indicators`, `intel471_reports`, `intel471_alerts`

Queries Intel 471's Verity471 adversary intelligence platform. Use for underground threat
actor tracking: searching for IOCs observed in criminal forums, reading finished
intelligence reports on threat groups, and reviewing priority alerts. Answers
questions like "has this hash been discussed in underground markets?" or "what
campaigns are targeting our sector this week?"

---

### claroty — OT/IoT asset and vulnerability context

**Server:** `claroty_server.py` | **Tools:** `claroty_devices`, `claroty_vulnerabilities`

Queries Claroty xDome for the OT/IoT/cyber-physical device inventory. Use to
determine internal exposure: "do we have devices affected by this ICS advisory?",
"which assets in our manufacturing sites run this vulnerable firmware?", or "show
me all Purdue Level 1 devices with critical risk scores." Supports pagination for
fleet-wide queries. This is your ground truth for whether an OT vulnerability is
theoretical or actually present in your environment.

---

### rapid7 — Vulnerability management asset correlation

**Server:** `rapid7_server.py` | **Tools:** `rapid7_assets_by_cve`

Queries Rapid7 InsightVM for assets affected by a specific CVE. Use when you have
a CVE from an advisory and need to know "how many of our IT assets are actually
vulnerable to this, and where are they?" Complements Claroty (which covers OT) by
providing the IT-side exposure picture.

---

### ics-advisories — ICS-CERT advisory lookup

**Server:** `ics_server.py` | **Tools:** `ics_advisories`, `ics_vendors`, `ics_products`

Queries ICS-CERT/CISA advisory data via RapidAPI. Use to find advisories by
vendor or product name when assessing OT-specific vulnerabilities. Provides
advisory metadata, affected products, and severity ratings for industrial control
system vulnerabilities. Best-effort source — cross-reference with NVD and vendor
advisories for completeness.

---

### threatq — Threat intelligence platform (TIP) queries

**Server:** `threatq_server.py` | **Tools:** `tq_search_indicator`, `tq_recent_indicators`, `tq_events`

Queries ThreatQ (via Health-ISAC TAXII feed). Use to check if an indicator already
exists in your TIP before creating duplicates, to pull context on known-bad
indicators (scores, sources, related events), or to review recent indicators
ingested from ISAC sharing. Answers "do we already know about this IOC?" and
"what's the community consensus on this indicator?"

---

### enrich — Multi-source indicator enrichment

**Server:** `enrich_server.py` | **Tools:** `enrich_indicator`

Enriches a single indicator (IP, domain, hash, URL) by querying multiple backends
and returning a consolidated view. Use when triaging an indicator and you want a
quick reputation/context check without manually querying each vendor separately.
The single-call alternative to running Shodan + NVD + ThreatQ individually.

---

### falcon-mcp — Endpoint detection (CrowdStrike Falcon)

**Server:** `falcon_launcher.py` | **Tools:** *(provided by falcon-mcp)*

Launches the CrowdStrike `falcon-mcp` package with credentials from Key Vault.
Gives Claude access to Falcon's endpoint detection and response tools: host
lookups, detection queries, IOC searches across your managed endpoint fleet. Use
when you need to know "has this indicator been seen on any of our endpoints?" or
"show me recent detections related to this threat actor's TTPs."

---

### splunk-mcp-server — SIEM queries (Splunk Enterprise Security)

**Server:** `splunk_launcher.py` | **Tools:** *(provided by Splunk ES MCP)*

Proxies to Splunk Enterprise Security's native MCP endpoint via `mcp-remote`.
Gives Claude access to Splunk's search capabilities: running SPL queries, checking
notable events, correlating log data. Use for detection validation ("did our SIEM
fire on this IOC?"), log-level threat hunting, and pulling event context during
incident triage.

---

### umbrella — DNS and domain reputation (Cisco Umbrella Investigate)

**Server:** `umbrella_server.py` | **Tools:** `umbrella_categorize`, `umbrella_security`, `umbrella_risk_score`, `umbrella_subdomains`

Queries Cisco Umbrella Investigate for DNS layer intelligence on a domain: its
content and security categories, the security scores behind a verdict, an
overall risk score, and known subdomains. Use it when a domain surfaces in a
report or an alert and the question is what the resolver already knows about it
before anyone visits it. Passive DNS and subdomain enumeration also support
infrastructure pivoting from one known bad domain to the rest of a cluster.

---

### urlscan — Page behaviour and phishing kit analysis

**Server:** `urlscan_server.py` | **Tools:** `urlscan_search`, `urlscan_result`, `urlscan_response`, `urlscan_submit`

Reads urlscan.io. `urlscan_search` finds existing public scans of a domain,
IP, hash or page structure; `urlscan_result` returns one scan's verdicts,
requests and page metadata; `urlscan_response` fetches a captured response body
with a per request hash, which is what makes source level review of a phishing
kit possible without ever visiting the live page. `urlscan_submit` runs a fresh
scan and defaults to private visibility.

**Submit carefully.** A public submission is visible to everyone, including the
operator of the page being scanned. Search first, and submit nothing internal.

---

### joesandbox — Malware and URL sandbox analysis

**Server:** `joesandbox_server.py` | **Tools:** `joesandbox_search`, `joesandbox_analysis_info`, `joesandbox_report`, `joesandbox_submit_url`, `joesandbox_submit_sample_url`, `joesandbox_submission_info`, `joesandbox_systems`, `joesandbox_account`, `joesandbox_online`

Queries Joe Sandbox Cloud API v2. Search existing analyses by hash, filename, or
URL; fetch analysis status and detection by `webid`; download a JSON report; or
submit a website URL / hosted file URL for a fresh run. Prefer search before
submit. Auth is the `apikey` form field from Key Vault (`joesandbox-api-key`).
Default API host is `https://www.joesandbox.com/api`. Optional
`joesandbox-api-url` overrides that for legacy Cloud or on-prem.

**Submit carefully.** A submission uses your Cloud quota and may share the sample
with the sandbox operator under their terms. Search first; submit nothing
internal unless that is intentional.

---

### hybrid-analysis — Malware and URL sandbox analysis

**Server:** `hybridanalysis_server.py` (config name `hybrid-analysis`) | **Tools:** `hybridanalysis_search_hash`, `hybridanalysis_search_terms`, `hybridanalysis_overview`, `hybridanalysis_report_summary`, `hybridanalysis_report_state`, `hybridanalysis_submit_url`, `hybridanalysis_submit_url_to_file`, `hybridanalysis_environments`, `hybridanalysis_key_info`

Queries Hybrid Analysis (Falcon Sandbox) API v2. Search by hash or IOC terms
(domain, host, filename, family, tag); fetch overview / report summary; submit a
URL or file-URL for sandbox analysis. Prefer search before submit. Auth is the
`api-key` header from Key Vault (`hybrid-analysis-api-key`). Requests use the
API-required `User-Agent: Falcon Sandbox`. Default base is
`https://hybrid-analysis.com/api/v2`.

**Submit carefully.** Submissions use your quota and contact the target URL.
Search first; submit nothing internal unless that is intentional.

---

### z3 — Formal proofs (Z3 SMT solver)

**Server:** `z3_server.py` | **Tools:** `z3_entails`, `z3_check_consistency`, `z3_smt_prove`

Runs the [Z3](https://github.com/Z3Prover/z3) solver locally to decide true or
false questions instead of judging them: does a conclusion follow from premises,
do a set of rules contradict each other, can detection logic miss a case. Typical
CTI uses are proving a correlation search cannot miss events at a time bucket
boundary, checking that a Sigma rule and its SPL translation fire on the same
events, and finding the conflicting pair in a set of allow and deny rules.

* `z3_entails` takes premises and a conclusion in propositional logic
  (`~ & | -> <->`) and returns a counterexample when the conclusion does not follow.
* `z3_check_consistency` returns a minimal conflicting subset, or an example
  assignment when the formulas can all hold.
* `z3_smt_prove` accepts full SMT-LIB 2 (integers, reals, bit vectors, arrays)
  for time windows, thresholds and arithmetic.

No network calls and no credentials: it needs no Key Vault secret and works
offline. Timeouts are capped at 45 seconds. Optional HTTP mode, for hosting it
as a claude.ai connector, requires a bearer token (see below). Code lives in `z3_server.py` (tools)
and `z3_core.py` (solver logic).

#### Install and run the Z3 server locally

1. Install dependencies (this pulls in `z3-solver`):

   ```powershell
   cd C:\Users\<user>\projects\CTI-MCPs
   uv sync
   ```

2. Check it works:

   ```powershell
   uv run pytest tests/test_z3_server.py
   uv run python -c "import z3_server; print(z3_server.z3_entails(['a -> b', 'a'], 'b'))"
   ```

   The second command should print a result containing `'entails': True`.

3. Add it to Claude Desktop. Copy the `z3` entry from
   `claude_desktop_config.reference.json` into `%APPDATA%\Claude\claude_desktop_config.json`
   (no `env` block is needed), then fully quit and relaunch Claude Desktop:

   ```json
   "z3": {
     "command": "cmd",
     "args": ["/c", "uv", "run", "--directory", "C:\\Users\\<user>\\projects\\CTI-MCPs", "z3_server.py"]
   }
   ```

4. Add it to Claude Code (optional), available in every project:

   ```powershell
   claude mcp add z3 --scope user -- uv run --directory C:\Users\<user>\projects\CTI-MCPs z3_server.py
   ```

   On macOS or Linux use the path of your clone, for example
   `uv run --directory ~/projects/CTI-MCPs z3_server.py`.

5. Try it. Ask Claude:

   > "Use Z3 to prove whether a 15 minute sliding window can miss two events
   > that are 5 minutes apart."

#### Host it for claude.ai (token required)

Locally the server talks to Claude over stdio and opens no network port, which
is the safest way to run it. To use it from claude.ai on the web or phone it has
to be reachable over HTTPS, and an MCP endpoint with no login answers anyone who
finds the URL. HTTP mode therefore refuses to start without a token, and every
request must send `Authorization: Bearer <token>`; anything else gets a 401.

1. Generate a token and keep it in a password manager (never commit it):

   ```powershell
   uv run python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. Run the server in HTTP mode with the token in `Z3_MCP_TOKEN`. It binds to
   `127.0.0.1` by default; use `--host 0.0.0.0` only on a host that puts HTTPS in
   front of it (Cloud Run, Railway, Fly.io, Render, or a reverse proxy):

   ```powershell
   $env:Z3_MCP_TOKEN = "<token>"
   uv run z3_server.py --http --host 0.0.0.0 --port 8000
   ```

   On macOS or Linux: `Z3_MCP_TOKEN=<token> uv run z3_server.py --http --host 0.0.0.0 --port 8000`.
   On a hosting platform, store the token as a secret environment variable.

3. In claude.ai go to Settings, Connectors, Add custom connector. Enter
   `https://<your-host>/mcp` as the URL, and under Request headers add
   `Authorization` with the value `Bearer <token>`.

4. Or connect Claude Code to the hosted copy:

   ```powershell
   claude mcp add --transport http z3 https://<your-host>/mcp --header "Authorization: Bearer <token>"
   ```

5. Check it is locked: a request without the token must return 401.

   ```powershell
   curl.exe -s -o NUL -w "%{http_code}" -X POST https://<your-host>/mcp
   ```

If the token leaks, set a new `Z3_MCP_TOKEN`, restart the server, and update the
connector header. To take it offline, stop the service and remove the connector.

To run it by hand (it waits for JSON RPC on stdin, so it will look idle):

```powershell
uv run z3_server.py
```

---

## Credentials

All credentials resolve from **Azure Key Vault** at startup. Nothing is stored on
disk or committed to the repo.

Resolution order:

1. **Process environment** — an explicitly set variable always wins (useful for
   testing or overriding a single credential).
2. **Azure Key Vault** — if `KEY_VAULT_URL` is set and `az login` has been done,
   secrets are fetched once at startup and held in memory only.
3. **None** — tools return a clear error naming the missing credential.

### Prerequisites for Key Vault

1. Install the [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli)
2. Run `az login`
3. Your identity needs the **Key Vault Secrets User** role on your vault

### Secret name mapping

| Environment variable | Key Vault secret name |
|---|---|
| `SHODAN_API_KEY` | `shodan-api-key` |
| `NVD_API_KEY` | `nvd-api-key` |
| `INTEL471_CLIENT_ID` | `intel471-client-id` |
| `INTEL471_CLIENT_SECRET` | `intel471-client-secret` |
| `CLAROTY_API_TOKEN` | `claroty-api-token` |
| `CLAROTY_API_HOST` | `claroty-api-host` |
| `RAPID7_API_KEY` | `rapid7-api-key` |
| `RAPID7_REGION` | `rapid7-region` |
| `RAPIDAPI_ICS_KEY` | `rapidapi-ics-key` |
| `RAPIDAPI_ICS_HOST` | `rapidapi-ics-host` |
| `TQ_URL` | `threatq-url` |
| `TQ_CLIENT_ID` | `threatq-client-id` |
| `TQ_CLIENT_SECRET` | `threatq-client-secret` |
| `HISAC_TAXII_URL` | `hisac-taxii-url` |
| `HISAC_USERNAME` | `hisac-username` |
| `HISAC_PASSWORD` | `hisac-password` |
| `FALCON_CLIENT_ID` | `falcon-client-id` |
| `FALCON_CLIENT_SECRET` | `falcon-client-secret` |
| `FALCON_BASE_URL` | `falcon-base-url` |
| `AUTH_HEADER` | `splunk-auth-header` |
| `UMBRELLA_INVESTIGATE_TOKEN` | `umbrella-investigate-token` |
| `UMBRELLA_API_KEY` | `umbrella-api-key` |
| `UMBRELLA_API_SECRET` | `umbrella-api-secret` |
| `URLSCAN_API_KEY` | `urlscan-api-key` |
| `JOESANDBOX_API_KEY` | `joesandbox-api-key` |
| `JOESANDBOX_API_URL` | `joesandbox-api-url` (optional; Cloud default if unset) |
| `HYBRID_ANALYSIS_API_KEY` | `hybrid-analysis-api-key` |
| `HYBRID_ANALYSIS_API_URL` | `hybrid-analysis-api-url` (optional; Cloud default if unset) |

---

## Claude Desktop configuration

### Option A: Key Vault (recommended)

No credentials on disk. Each server entry looks like:

```json
"shodan": {
  "command": "cmd",
  "args": ["/c", "uv", "run", "--directory", "C:\\Users\\<user>\\projects\\CTI-MCPs", "shodan_server.py"],
  "env": { "KEY_VAULT_URL": "https://your-keyvault-name.vault.azure.net/" }
}
```

See `claude_desktop_config.reference.json` for the full config with all servers.

### Option B: A single override, in the process environment

There is deliberately no credential file. Secrets live in the vault, and the
only supported way around it is a process environment variable, which a server
reads in preference to the vault value for that one credential:

```powershell
$env:SHODAN_API_KEY = "..."    # this shell only; nothing written to disk
uv run --directory C:\Users\<user>\projects\CTI-MCPs shodan_server.py
```

Use it to test one key without touching the vault. It lasts as long as the
shell does. Do not add a `.env` file to carry these instead: a credential file
is the thing this design is avoiding, and `.env` stays in `.gitignore` so an
accidental one is never committed.

---

## Testing connections

Verify all vendors are reachable:

```powershell
cd C:\Users\<user>\projects\CTI-MCPs
$env:KEY_VAULT_URL = "https://your-keyvault-name.vault.azure.net/"
uv run test_connections.py
```

The z3 server makes no network calls, so it is not in this check; test it with
`uv run pytest tests/test_z3_server.py`.

Expected output:

```
============================================================
cti-feeds connection test
============================================================

  [+] Shodan               PASS   resolved google.com -> ...
  [+] NVD                  PASS   CVE-2024-3400 found
  [+] Intel 471            PASS   indicatorTotalCount=0
  [+] Claroty xDome        PASS   HTTP 200, got device data
  [+] Rapid7 InsightVM     PASS   HTTP 200, asset query works
  [+] RapidAPI ICS         PASS   780 ICS vendors available
  [+] Health-ISAC          PASS   TQ connected, 21M indicators

------------------------------------------------------------
  7 passed, 0 failed, 0 skipped
```

---

## Design notes

**Response trimming** — Claude Desktop truncates MCP tool output at ~25,000 tokens.
Raw API responses from Shodan or Claroty easily exceed that. Each server keeps only
analyst-relevant fields and caps list results at 25 items per page.

**Pagination** — Tools that query large datasets (e.g. `claroty_devices`) support
`offset` and `limit` parameters so callers can page through results.

**Tool docstrings are the selection prompt** — Claude picks tools by reading their
descriptions, so they explain *when an analyst would reach for this tool*, not what
the underlying API endpoint is called. Keep that style when adding vendors.

**Logging goes to stderr** — Never print to stdout. It is the MCP JSON-RPC
transport. Any stray output corrupts the protocol stream and Claude Desktop will
report "Server disconnected."

**Fault isolation** — Each vendor is its own process. If Claroty's API is down,
Shodan and NVD still work. You can disable any server in the config without
affecting the others.

---

## Known limitations

| Connector | Issue |
|---|---|
| `ics_advisories` | RapidAPI endpoint returns identical empty responses for valid and invalid queries — cannot distinguish "no results" from "broken." Treat as best-effort. |
| `claroty_vulnerabilities` | The `known_exploited` field reflects Claroty's internal data, which may lag CISA KEV by days. Cross-check with NVD when freshness matters. |

---

## Adding a new vendor

1. Create `vendor_server.py` using the existing servers as a template
2. Import from `_shared.py` for credential resolution and HTTP helpers
3. Add the server to `claude_desktop_config.reference.json`
4. Add the vendor's secrets to `SECRET_MAP` in `_shared.py`
5. Add the vendor's secrets to the Key Vault, named as `SECRET_MAP` expects
6. Add a connectivity check to `test_connections.py`
