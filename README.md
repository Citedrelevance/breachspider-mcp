# BreachSpider MCP server

<p align="center"><img src="https://raw.githubusercontent.com/Citedrelevance/breachspider-mcp/main/assets/breachspider-mcp-logo-256.png" alt="BreachSpider MCP server logo" width="160" height="160"></p>

<!-- mcp-name: com.breachspider/mcp -->

[![BreachSpider MCP server](https://glama.ai/mcp/servers/Citedrelevance/breachspider-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Citedrelevance/breachspider-mcp) [![mcptry](https://mcptry.com/badge/com.breachspider/mcp)](https://mcptry.com/servers/com.breachspider/mcp)

A local, read only [MCP](https://modelcontextprotocol.io) server that lets AI agents (Claude Code, Claude Desktop,
Cursor and any other MCP client) check industrial and IT devices against the
[BreachSpider](https://breachspider.com/developers) device API.

Give it a vendor, product and firmware version exactly as your inventory says. It returns the CVEs that affect
that version, the affected range and where it comes from, the fix, the vendor advisory and a fix plan. No CPE
strings needed.

## Tools

| Tool | Arguments | What it does |
| --- | --- | --- |
| `correlate_devices` | `assets` (list of `vendor`, `product`, `version`, optional `asset_id`); optional `confirmed_only`, `known_exploited_only`, `fix_available_only`, `max_findings` | CVEs for each device at its exact version, in priority order, with the fix plan, coverage, warnings, `needs_review`, a `result_hash` and a `status_hash` with its `status_facts` |
| `check_changes` | `assets` (as above, each with its stored `result_hash`; optional `status_hash` and `status_facts`) | Cheap repeat check: get back which devices changed, and with `status_hash` which ones changed status (known-exploited, lifecycle, firmware currency) and why |
| `get_fix_plan` | `asset` (one `vendor`, `product`, `version`) | Fix groups and fix plan for one device |
| `lookup_cve` | `cve_id` (for example `CVE-2024-9137`) | BreachSpider's record for one CVE, trimmed |
| `check_windows_host` | `assets` (list of `os_product`, `edition_id`, `os_build`, `architecture`, optional `installed_kbs`, `installation_type`, `esu_enrolled`, `display_version`, `asset_id`); optional `max_findings` | Windows hosts against Microsoft's own patch data, stored nowhere: confirmed open, cleared and needs review counts, the top open and needs review CVEs with fixed build, KB and Microsoft source, fix groups and a `result_hash` |
| `submit_device_batch` | `assets` (as for `correlate_devices`, up to 5,000); optional `max_findings` (default 10) | Queues one batch job for a long inventory and returns a `job_id` at once. The same list sent again within 24 hours returns the original job, so a retry never charges twice |
| `get_device_batch` | `job_id`; optional `cursor`, `page_size` (default 20, at most 50) | Progress while the job runs; once finished, the summary and a page of results (each the same as a `correlate_devices` result) with `next_cursor` |
| `search_products` | `vendor`; optional `product` (part of the name) | How the catalog names a vendor and its products: up to 3 vendors, each with up to 15 products and their CVE counts. Only products with at least one CVE are listed, so it never answers whether a device is affected (use `correlate_devices` for that) |
| `check_sbom` | `sbom_path` (a local CycloneDX or SPDX JSON file) or `sbom_json` (the document); optional `confirmed_only`, `known_exploited_only`, `fix_available_only`, `max_findings` | Every unique component of a software bill of materials checked like `correlate_devices` (one device check each; identical components count once), each result with the SBOM entries it covers (`sbom_components`), plus the document summary and skipped components with a reason. At most 200 unique components per call (25 on the hosted server) |
| `read_sbom` | `sbom_path` or `sbom_json` | The SBOM read into device records with the entries each covers, without checking them: no device checks are used |

The SBOM tools read CycloneDX JSON (1.2 to 1.6), SPDX JSON (2.2, 2.3) and SPDX 3.0 JSON-LD; convert XML or SPDX tag-value files to JSON first. A local file is read only if it is a CycloneDX or SPDX JSON document; anything else is refused and nothing is sent. The hosted server takes the document as `sbom_json` (up to 200 KB), since it cannot read your files. They use `POST /api/v1/assets/correlate-sbom` and `POST /api/v1/assets/sbom-to-assets`; demo mode cannot use them. Nothing is stored, and people, email addresses and network identifiers in an SBOM are never used or returned.

All are read only except `submit_device_batch`, which queues a job and uses the key's quota. The first four use the three endpoints a trial key can call:
`POST /api/v1/assets/correlate-cves`, `POST /api/v1/assets/correlate-cves/check` and `GET /api/v1/cves/{id}`.
`check_windows_host` uses `POST /api/v2/assets/check-windows`, which stores nothing about the hosts and needs a
partner, integration testing or customer key; trial keys and demo mode cannot use it. It takes at most 25 hosts per call.
The batch tools use `POST /api/v1/batches` and `GET /api/v1/batches/{id}` (and `/results`). They need a partner or
customer key with batch jobs enabled; trial keys and demo mode cannot use them. Results are kept 30 days.
`search_products` uses `GET /api/v1/catalog/vendors` and `GET /api/v1/catalog/products`. It needs a customer, partner
or integration testing key; trial keys and demo mode cannot use it. Integration testing keys (for partners building an
integration, see [integration testing access](https://breachspider.com/docs/integrations/integration-testing/)) can use
every tool except the two batch tools.

## Install

Requires Python 3.10 or newer. Install with [pipx](https://pipx.pypa.io), which puts a `breachspider-mcp` command
on your path.

1. Install pipx and add its folder to your path:

   ```bash
   # macOS
   brew install pipx
   pipx ensurepath

   # Debian / Ubuntu
   sudo apt install pipx
   pipx ensurepath

   # Windows (PowerShell)
   py -m pip install --user pipx
   py -m pipx ensurepath
   ```

2. Open a new terminal so the path change applies, then install:

   ```bash
   pipx install breachspider-mcp
   ```

### Option: run with uvx instead

To run it without installing, install [uv](https://docs.astral.sh/uv/getting-started/installation/) first, then use
`uvx breachspider-mcp` wherever this README uses `breachspider-mcp`.

## Try it with no key

With no key the server runs in demo mode on six example devices. Ask your agent:

> Check a Moxa EDS-518A on firmware V3.5 for vulnerabilities.

It returns three CVEs (CVE-2024-9137, CVE-2024-7695, CVE-2024-9404) with the fix, security patch 3.11.2, and
Moxa's advisory. Example devices: Moxa EDS-518A V3.5; Siemens SCALANCE XC208 V4.2.0; Siemens SCALANCE X200 5.2.0;
Rockwell Automation 1756-EN2TR Series C 11.002; Schneider Electric EGX150/Link150 Ethernet Gateway 5.0.24;
ABB AC500 CPU Firmware 3.8.0.

To check your own devices, [start a free 14 day trial](https://breachspider.com/developers/start)
(750 device checks, no card). Monthly plans cover every integration:
[see plans and pricing](https://breachspider.com/developers/pricing).

## API key

Set `BREACHSPIDER_API_KEY` to your key. Get a free 14 day trial key at
[breachspider.com/developers/start](https://breachspider.com/developers/start). API plan customers make, rotate and
revoke keys on the developer dashboard at
[breachspider.com/developers/billing](https://breachspider.com/developers/billing).

With no key the server runs in **demo mode: public example access only**, using a short lived public demo token.
Every result says so. For your own devices, start a free trial at
[breachspider.com/developers/start](https://breachspider.com/developers/start); for partner keys, use "Talk to us" on
[breachspider.com/developers](https://breachspider.com/developers).

The key is only read from the environment. It is never logged or returned in tool output.

### Integration testing keys

Partners building an integration on BreachSpider get complimentary integration testing access: register at
[breachspider.com/developers/start?for=partner](https://breachspider.com/developers/start?for=partner), tell your
BreachSpider contact the email you used, and make your key at
[breachspider.com/developers/billing](https://breachspider.com/developers/billing) once the access is approved
([guide](https://breachspider.com/docs/integrations/integration-testing/)). It lasts 30 days with 5,000 device checks,
200 devices per request, 30 requests a minute and 2 keys; it is never charged and never converts to a paid plan.

With an integration testing key, `correlate_devices`, `check_changes`, `get_fix_plan`, `lookup_cve`,
`check_windows_host` and `search_products` work. `submit_device_batch` and `get_device_batch` do not: batch jobs are
not included. The server then tells the agent that the key is valid and the action is not included, with
`retry_guidance` action `contact_us`, so the agent never retries or blames the key.

## Setup

### Claude Code

**Plugin (hosted server, no install or key on your machine).** In Claude Code:

```
/plugin install breachspider --marketplace Citedrelevance/breachspider-mcp
```

It connects to `https://mcp.breachspider.com/mcp`; you sign in to BreachSpider in the browser the first time and
approve the access. It also adds a skill that tells Claude when to use the tools and how to report results that need
review. You can remove the connection at any time on the
[Integrations page](https://breachspider.com/app/integrations), under **Connected apps** (linked from the developer
dashboard).

**Local server.** With the key in your shell's `BREACHSPIDER_API_KEY` variable:

```bash
claude mcp add breachspider -e BREACHSPIDER_API_KEY="$BREACHSPIDER_API_KEY" -- breachspider-mcp
```

If you use uv instead of pipx, end the command with `-- uvx breachspider-mcp`.

Add `--scope user` to make it available in every project. Leave out `-e ...` for demo mode.

Claude Code stores the key in its MCP config, and `claude mcp get breachspider` prints it in plain text. Don't run
that command while sharing your screen or recording, and don't paste its output anywhere.

### Claude Desktop

Edit `claude_desktop_config.json` (Settings, Developer, Edit Config) and restart Claude Desktop:

```json
{
  "mcpServers": {
    "breachspider": {
      "command": "/full/path/to/breachspider-mcp",
      "env": { "BREACHSPIDER_API_KEY": "bs_live_your_key" }
    }
  }
}
```

Use the full path from `which breachspider-mcp`; Claude Desktop does not read your shell path.

### Cursor

Add the same block to `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project):

```json
{
  "mcpServers": {
    "breachspider": {
      "command": "/full/path/to/breachspider-mcp",
      "env": { "BREACHSPIDER_API_KEY": "bs_live_your_key" }
    }
  }
}
```

## Prefer plain HTTP?

Try the same device checks in the [BreachSpider Postman workspace](https://www.postman.com/breachspider-2399310/breachspider-api). The example devices need no key.

## Agent frameworks

Runnable examples for LangChain / LangGraph, the OpenAI Agents SDK, Google ADK, CrewAI and n8n are in
[examples/](examples/).

## Example question

> We have a Moxa EDS-518A switch on firmware V3.5. Which CVEs affect it, are any known-exploited, and what
> version fixes them? Cite the sources.

The agent calls `correlate_devices` and answers with three CVEs, all fixed by security patch 3.11.2, citing
Moxa advisory MPSA-241156.

> Check ./gateway-firmware.cdx.json for vulnerabilities. Which components have known-exploited CVEs, and which
> components could you not identify?

The agent calls `check_sbom` with the file path, lists the findings per component with the SBOM entries they cover,
and lists unresolved and skipped components separately instead of calling them clean.

> Is our Windows Server 2019 Standard on build 10.0.17763.6189 with KB5041578 installed missing any security
> updates? Which known-exploited CVEs are still open, and which update closes them?

The agent calls `check_windows_host`, reports the confirmed open count, the known-exploited CVEs first, the
cumulative update that clears them, and any CVEs that need review. Nothing about the host is stored.

## Privacy

Only `vendor`, `product`, `version` and an optional `asset_id` (plus `result_hash`, `status_hash` and the API's own `status_facts` for `check_changes`) are sent.
Any other field is dropped before the request. Fields that look identifying (host name, IP or MAC address, user,
site, location, serial number and similar) are listed in the output under `privacy.dropped_identifying_fields`.
For `check_windows_host`, only the Windows host fields listed in the tools table are sent, and the same
identifying-field rules apply. An `asset_id` that contains an IP, MAC or email address, or is a domain or fully qualified host name (for example
`10.20.30.40` or `sw-core-1.plant.example.com`), is replaced with a neutral id such as `asset-1`. Tag-shaped ids such
as `PLC-LINE-2` or `plant-a-sw01` are kept, so results map back to your own equipment.

## Honest results

Each device gets an `assessment` sentence. An unresolved device, partial coverage, a product with no version data
or an empty list is never reported as clean, and `needs_review` is always passed through. Agents are told to
repeat this in their answer.

## Trial limits and errors

API errors come back as plain messages, including `TRIAL_REQUIRED`, `TRIAL_SCOPE`, `TRIAL_BATCH_LIMIT`
(25 devices per call on a trial), the trial limit (750 device checks; the message gives usage and when the trial
ends) and `TRIAL_ENDED`, each with a link to the developer page and a way to talk to us. `check_changes` costs a
tenth of a device check, so use it for repeat checks.

Every failed tool call starts with one sentence the agent acts on and ends with the API's retry guidance:

```
Do not retry this call; the trial has ended. Tell the user to start a new trial or ask for a partner key. TRIAL_ENDED: ...
retry_guidance: {"retryable": false, "retry_after_seconds": null, "action": "contact_us"}
```

`retryable` is true only when the same call may succeed later (then the sentence is "Retry after N seconds.");
`action` is one of `retry_later`, `wait_until_reset`, `reduce_batch`, `fix_input`, `use_different_key` and
`contact_us`. The tool descriptions tell the agent never to retry when `retryable` is false. The server itself never
retries.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest                          # unit tests (mocked) plus live demo mode tests
BREACHSPIDER_SKIP_LIVE=1 .venv/bin/python -m pytest # offline only
npx @modelcontextprotocol/inspector --cli .venv/bin/breachspider-mcp --method tools/list
```

`BREACHSPIDER_BASE_URL` points the server at another deployment (default `https://breachspider.com`).

## License

MIT, same as the BreachSpider Python SDK. See [LICENSE](LICENSE).
