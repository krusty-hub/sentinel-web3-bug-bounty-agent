# SENTINEL

**Security ENgineering, Testing, Intelligence, and Networked Exploitation Layer**

A multi-agent Web3 bug bounty researcher. SENTINEL builds an intelligence
model of a target before active testing, treats Web2 and Web3 as one attack
surface, and refuses to report anything it cannot prove. No PoC, no report.

Python 3.12 or newer. The core uses only the Python standard library, so a
normal install has no required pip dependencies.

## Run it on your own PC

### 1. Install

Windows PowerShell:

```powershell
git clone https://github.com/krusty-hub/sentinel-web3-bug-bounty-agent
cd sentinel-web3-bug-bounty-agent
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
sentinel --help
sentinel tools doctor
```

If PowerShell blocks activation, run this once in that terminal, then
activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

macOS or Linux:

```bash
git clone https://github.com/krusty-hub/sentinel-web3-bug-bounty-agent
cd sentinel-web3-bug-bounty-agent
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
sentinel --help
sentinel tools doctor
```

Check your Python version with `python --version`. It must be 3.12 or newer.
If `sentinel` is not found, your virtual environment is probably not active.
You can also run it without installing the console script:

```bash
PYTHONPATH=src python -m sentinel --help
```

On Windows PowerShell, the no-install form is:

```powershell
$env:PYTHONPATH = "src"
python -m sentinel --help
```

### 2. Create a scope file

SENTINEL is deny by default. Put only assets the program authorizes you to
test in `scope.json`. A minimal web and contract scope looks like this:

```json
{
  "name": "example-protocol",
  "protocol_type": "lending",
  "platform": "immunefi",
  "domains": ["example.com", "*.example.com"],
  "excluded_domains": ["status.example.com"],
  "contracts": [
    {
      "address": "0x1111111111111111111111111111111111111111",
      "chain_id": 1,
      "label": "Vault"
    }
  ],
  "chain_ids": [1],
  "known_issues": [
    "Paste known issue titles here so SENTINEL can exclude duplicates"
  ],
  "rewards": {
    "critical": 100000,
    "high": 25000,
    "medium": 5000,
    "low": 1000
  },
  "rules": {
    "rate_limit_rps": 1
  }
}
```

Scope input also accepts Immunefi JSON, HackenProof YAML, plain text, or
manual `--domain` and `--contract` flags. Templates are in
`examples/scope-templates/`.

Verify scope before any active work:

```bash
sentinel init ./engagement --scope scope.json
sentinel scope-check --scope scope.json --url https://app.example.com
```

`init` creates `engagement/sentinel.db`. Use a fresh database per target or
per run when you want clean finding IDs.

### 3. Real engagement commands

Passive recon. `--online` enables third-party recon APIs. Missing API keys
are reported honestly and do not fake results:

```bash
sentinel recon --scope scope.json --db engagement/sentinel.db --online \
  --github-repo owner/repo --defillama-slug example-protocol
```

Map web pages, same-scope scripts, linked source maps, routes, params, env
vars, and redacted key classifications:

```bash
sentinel map --scope scope.json --db engagement/sentinel.db \
  --web-url https://app.example.com \
  --web-url https://docs.example.com
```

Full pipeline with local contract and bundle inputs:

```bash
sentinel run --scope scope.json --db engagement/sentinel.db \
  --contract-file Vault.sol --bundle app.js \
  --tvl 50000000 --bounty-cap 100000 --platform immunefi \
  --out engagement/run-out.json
```

Non-Solidity source trees are read as text only. SENTINEL never builds or
executes them:

```bash
sentinel run --scope scope.json --db engagement/sentinel.db \
  --source-dir ./node-src --source-dir ./indexer-src \
  --out engagement/source-run.json
```

Authorized Web2 checks. Only use `--authorized-active` when the program
rules allow active testing on those exact assets. The default rate is
1 request per second per domain:

```bash
sentinel run --scope scope.json --db engagement/sentinel.db \
  --web-url https://app.example.com \
  --authorized-active --xss-checks --sqli-checks \
  --exposed-checks --admin-checks --rps 1 \
  --out engagement/web-run.json
```

What those flags do:

| Flag | Behaviour |
| --- | --- |
| `--xss-checks` | Benign reflected marker and DOM sink checks |
| `--sqli-checks` | Quote and harmless true/false differentials on discovered params only. No data extraction, no UNION, no delay payload |
| `--exposed-checks` | Route, bundle, source-map, env-var, and redacted key inventory, plus sensitive-route status checks |
| `--admin-checks` | One unauthenticated GET per discovered or standard admin, debug, or internal route. No credential guessing and no auth-bypass payloads |

Dual-account BOLA and BFLA checks need sessions and endpoint specs that you
own. `sessions.json` contains operator test accounts only. Never put a
discovered credential in it:

```bash
sentinel hunt-web2 --scope scope.json --db engagement/sentinel.db \
  --base-url https://app.example.com --authorized-active \
  --sessions sessions.json --endpoints endpoints.json --resource-ids 1
```

Contract-only hunt, validation, report, dashboard, review queue, export,
and memory search:

```bash
sentinel hunt-web3 --scope scope.json --db engagement/sentinel.db \
  --contract-file Vault.sol --tvl 50000000 --bounty-cap 100000
sentinel validate --scope scope.json --db engagement/sentinel.db
sentinel dashboard --db engagement/sentinel.db
sentinel review --db engagement/sentinel.db
sentinel report --db engagement/sentinel.db --finding-id 1 \
  --platform immunefi --out engagement/report-1.md
sentinel export --db engagement/sentinel.db --format json \
  --out engagement/tig-export.json
sentinel memory --memory-db engagement/memory.db search "oracle staleness"
```

Finding IDs come from the `run` JSON output or the dashboard. A parked
finding has no passing PoC evidence and is not a reportable bug. Critical
findings and findings under 70 percent confidence go to human review.

Submission is dry-run by default:

```bash
sentinel submit --db engagement/sentinel.db --finding-id 1 \
  --platform immunefi
```

Real submission needs `--human-approved` plus platform credentials in the
environment. Read the generated report yourself before using that flag.

### 4. Optional API keys and tools

Copy `.env.example` to `.env` for reference, then set only the variables you
use in your shell or deployment environment. SENTINEL reads environment
variables; it does not load `.env` automatically.

| Variable | Used for |
| --- | --- |
| `ETHERSCAN_API_KEY` | Explorer contract data |
| `GITHUB_TOKEN` | Higher GitHub API limits |
| `SHODAN_API_KEY` | Shodan recon |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | Censys recon |
| `SECURITYTRAILS_API_KEY` | SecurityTrails recon |
| `DEDAUB_API_KEY`, `DEDAUB_API_URL` | Decompiler adapter |
| `SENTINEL_RPC_URL` | JSON-RPC proxy slot and fork context |
| `SENTINEL_LLM_BACKEND` | `claude`, `openai`, or `ollama` |
| `ANTHROPIC_API_KEY` | Claude LLM layer |
| `OPENAI_API_KEY` | OpenAI LLM layer |
| `OLLAMA_HOST` | Local Ollama endpoint |
| `IMMUNEFI_API_KEY`, `IMMUNEFI_API_URL` | Immunefi submission adapter |
| `HACKENPROOF_API_KEY` | HackenProof submission adapter |
| `HACKERONE_USERNAME`, `HACKERONE_API_TOKEN` | HackerOne submission adapter |

Windows PowerShell example:

```powershell
$env:ETHERSCAN_API_KEY = "your-key"
$env:SENTINEL_LLM_BACKEND = "ollama"
sentinel tools doctor
```

macOS or Linux example:

```bash
export ETHERSCAN_API_KEY="your-key"
export SENTINEL_LLM_BACKEND="ollama"
sentinel tools doctor
```

Optional external tools are detected at runtime: Slither, Aderyn, Halmos,
Foundry (`forge`, `cast`, `anvil`), ffuf, and nuclei. Install them with
their official installers and make sure they are on `PATH`, then run
`sentinel tools doctor`. Missing tools are reported as unavailable. Their
absence does not block the stdlib core.

Optional Python extras:

```bash
python -m pip install -e ".[slither]"
python -m pip install -e ".[playwright]"
```

### 5. Docker option

Put your scope at `data/scope.json`, then run:

```bash
docker compose up --build
```

The sentinel container has no direct internet route. Egress goes through
the scope allowlist proxy. See [docs/self-hosting.md](docs/self-hosting.md).

### 6. Troubleshooting

| Problem | Fix |
| --- | --- |
| `sentinel: command not found` | Activate `.venv`, or use `python -m sentinel` with `PYTHONPATH=src` |
| Python version error | Install Python 3.12 or newer and recreate `.venv` |
| `scope violation` | The URL, domain, contract, or chain is not in `scope.json`. Fix scope only if the program authorizes it |
| Active checks did nothing | Add `--authorized-active`, an in-scope `--web-url` or `--base-url`, and check the output coverage fields |
| SQLi candidates are zero | SENTINEL only tests discovered params with route co-occurrence. Add an in-scope page, bundle, OpenAPI file, or endpoint spec that exposes real params |
| 403, 429, disconnect, or WAF | SENTINEL stops that host and marks coverage incomplete. Slow down with `--rps 0.5` and respect program rules |
| Finding is parked | No passing PoC evidence, low confidence, or duplicate risk. It is not ready to submit |
| Report command cannot find ID | Use the finding ID from the same `--db` file that produced the run |
| Tool shows unavailable | Install the binary, put it on `PATH`, then rerun `sentinel tools doctor` |

Run the test suite after changing code:

```bash
python -m unittest discover -s tests
```

## Architecture

Eight agents, one shared Target Intelligence Graph (TIG). Agents never call
each other; each reads from and writes to the TIG, and the Orchestrator
sequences phases, owns scope, the task queue, and the cost budget.

| Agent | Role |
| --- | --- |
| Orchestrator | Scope, phase state machine, task queue, cost budget, parallel hunters |
| RECON | Passive intelligence, Protocol Intelligence Sheet, hypothesis seeding |
| MAPPER | Endpoints, auth flows, roles, GraphQL, ABI and contract surface |
| WEB2 Hunter | BOLA, BFLA, JWT, CORS, misconfiguration, auth, XSS, SQLi differentials, exposed routes and keys, admin-route status |
| WEB3 Hunter | Contract detectors, tool cross-validation, LLM business-logic layer |
| VALIDATOR | PoC gate, impact quantification, severity mapping, human review queue |
| REPORTER | Platform reports, triager simulation, dry-run submission adapters |
| MEMORY | Embeddings, similarity, cross-protocol transfer, yield index, dedupe |

WEB2 and WEB3 hunters run concurrently once mapping completes. State lives
in the TIG (SQLite property graph), exportable as JSON or GraphML, with a
full audit log of every action. See [docs/architecture.md](docs/architecture.md)
and the [blueprint traceability matrix](docs/traceability.md).

## Safety model

These constraints are enforced in code, not by prompt:

- **Deny by default scope.** Every HTTP action goes through a scope-checked
  client. Out-of-scope domains, contracts, and chains are refused and
  audit logged. Docker deployment adds a network-layer egress proxy that
  only allows scope hosts.
- **Active testing is opt-in.** It requires `--authorized-active` and an
  in-scope target. Default rate limit is 1 request per second per domain
  with jitter and User-Agent rotation. Hosts stop after 429, WAF challenge,
  or transport errors, and coverage is marked incomplete.
- **Benign probes only.** XSS uses inert markers. SQLi uses quote and
  true/false differentials with no extraction. Admin checks use one
  unauthenticated GET and stop at status evidence.
- **Dual-account methodology.** BOLA and BFLA tests use only accounts the
  operator controls. Other users' data is never touched.
- **Discovered credentials are never used.** They are documented redacted
  as findings, and the engagement continues without them.
- **No real transaction signing.** Foundry validation runs local fork tests
  only and never broadcasts.
- **Validation gate.** No PoC evidence means parked. Confidence under
  70 percent and all Critical findings route to the human review queue.
- **Submission is dry-run by default.** Real submission requires
  `--human-approved` plus platform credentials in the environment.

## Integrations

Real HTTP clients with env-key configuration and honest missing-key status:
crt.sh, Wayback CDX, GitHub, Etherscan, Blockscout, Sourcify, DefiLlama,
Shodan, Censys, SecurityTrails, Solodit, JSON-RPC proxy slot inspection
(EIP-1967, EIP-1822, beacon), and a decompiler adapter. Tool adapters detect
and parse real output from Slither, Aderyn, Halmos, Foundry, ffuf, and
nuclei when the binaries are installed, and report an honest unavailable
status when they are not. The LLM layer supports Claude, OpenAI, and local
Ollama with token and cost tracking. MCP client and server support covers
Burp, Etherscan, Foundry, and browser MCP servers. Detector plugins load
from a directory or the `sentinel.detectors` entrypoint group.

External services are unit tested with mocked transports and a local fixture
server; they are not claimed as live-tested against production APIs unless
a run output says so.

## Demo

The demo is secondary. It runs offline against a local fixture target and
sample contract:

```bash
sentinel demo sentinel-demo
```

## Honest limits

- Solidity analysis is heuristic static analysis plus tool adapters, not a
  compiler or formal verifier. Halmos and Foundry results depend on those
  tools being installed.
- Web checks only test discovered in-scope surfaces and params. A zero
  candidate count means no testable surface was discovered, not that the
  target is clean.
- The LLM layer needs an API key or a local Ollama instance; without one it
  reports unavailable and fabricates nothing.
- Recon sources that need keys stay unconfigured until keys are provided.
- Burp integration requires a Burp Suite Pro license and its MCP server.
- Live program testing requires the program's written authorization and
  rules; SENTINEL enforces scope but cannot grant permission.
- YAML scope parsing is a documented subset (maps, lists, scalars, inline
  lists), not full YAML.

## License

MIT. See [LICENSE](LICENSE).
