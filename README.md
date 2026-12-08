# SENTINEL

**Security ENgineering, Testing, Intelligence, and Networked Exploitation Layer**

A multi-agent Web3 bug bounty researcher. SENTINEL builds a complete
intelligence model of a target before it fires a single probe, treats the
Web2 and Web3 layers as one attack surface, and refuses to report anything
it cannot prove with a reproducible proof of concept. No PoC, no report.

Python 3.12, standard library only core, no pip dependencies required.

## Quick start

```bash
git clone https://github.com/krusty-hub/sentinel-web3-bug-bounty-agent
cd sentinel-web3-bug-bounty-agent

# Full offline demo: local fixture target, sample contract, all 8 agents
PYTHONPATH=src python3 -m sentinel demo sentinel-demo

# What is configured, which external tools exist
PYTHONPATH=src python3 -m sentinel tools doctor

# Run the test suite
PYTHONPATH=src python3 -m unittest discover -s tests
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
| WEB2 Hunter | BOLA, BFLA, JWT, CORS, misconfiguration, auth, injection differentials |
| WEB3 Hunter | Contract detectors, tool cross-validation, LLM business-logic layer |
| VALIDATOR | PoC gate, impact quantification, severity mapping, human review queue |
| REPORTER | Platform reports, triager simulation, dry-run submission adapters |
| MEMORY | Embeddings, similarity, cross-protocol transfer, yield index, dedupe |

WEB2 and WEB3 hunters run concurrently once mapping completes. State lives
in the TIG (SQLite property graph), exportable as JSON or GraphML, with a
full audit log of every action. See [docs/architecture.md](docs/architecture.md)
and the [blueprint traceability matrix](docs/traceability.md).

## Running an engagement

```bash
sentinel init ./engagement --scope scope.json
sentinel scope-check --scope scope.json --url https://app.example.com
sentinel recon --scope scope.json --db engagement/sentinel.db --online
sentinel map --scope scope.json --db engagement/sentinel.db --bundle app.js
sentinel hunt-web3 --scope scope.json --db engagement/sentinel.db \
  --contract-file Vault.sol --tvl 50000000 --bounty-cap 100000

# Non-Solidity targets (node software in C, C++, Go, Rust, Python, JS, TS).
# Source trees are read as text only, never built or executed.
sentinel run --scope scope.json --db engagement/sentinel.db \
  --source-dir ./node-src --source-dir ./indexer-src
sentinel hunt-web2 --scope scope.json --db engagement/sentinel.db \
  --base-url https://app.example.com --authorized-active \
  --sessions sessions.json --endpoints endpoints.json --resource-ids 1
# XSS mapping and benign reflected-marker checks on in-scope pages.
sentinel run --scope scope.json --db engagement/sentinel.db \
  --web-url https://app.example.com --authorized-active --xss-checks
sentinel validate --db engagement/sentinel.db
sentinel report --db engagement/sentinel.db --finding-id 1 --platform immunefi
sentinel dashboard --db engagement/sentinel.db
sentinel run --scope scope.json --db engagement/sentinel.db \
  --contract-file Vault.sol --bundle app.js
```

Scope input accepts Immunefi JSON (including asset lists), HackenProof
YAML, plain text, or manual `--domain` / `--contract` flags. Multi-chain
targets cover Ethereum, Arbitrum, Base, Optimism, BNB, Polygon, and Solana
program identifiers. Templates live in `examples/scope-templates/`.

## Safety model

These constraints are enforced in code, not by prompt:

- **Deny by default scope.** Every HTTP action goes through a scope-checked
  client. Out-of-scope domains, contracts, and chains are refused and
  audit logged. Docker deployment adds a network-layer egress proxy that
  only allows scope hosts.
- **Active testing is opt-in.** It requires `--authorized-active`, an
  in-scope base URL, and operator owned sessions. Default rate limit is
  1 request per second per domain with jitter and User-Agent rotation.
- **Dual-account methodology.** BOLA and BFLA tests use only accounts the
  operator controls. Other users' data is never touched.
- **Discovered credentials are never used.** They are documented as
  findings, redacted in evidence, and the engagement continues without them.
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

Copy `.env.example` to `.env` and fill only what you use. External services
are unit tested with mocked transports and a local fixture server; they are
not claimed as live-tested against production APIs.

## Deployment

```bash
# put your scope at data/scope.json first
docker compose up --build
```

The sentinel container has no direct internet route; egress goes through
the scope allowlist proxy. See [docs/self-hosting.md](docs/self-hosting.md).

## Honest limits

- Solidity analysis is heuristic static analysis plus tool adapters, not a
  compiler or formal verifier. Halmos and Foundry results depend on those
  tools being installed.
- The LLM layer needs an API key or a local Ollama instance; without one it
  reports unavailable and fabricates nothing.
- Recon sources that need keys (Shodan, Censys, SecurityTrails, Etherscan,
  Dedaub) stay unconfigured until keys are provided.
- Burp integration requires a Burp Suite Pro license and its MCP server.
- Live program testing requires the program's written authorization and
  rules; SENTINEL enforces scope but cannot grant permission.
- YAML scope parsing is a documented subset (maps, lists, scalars, inline
  lists), not full YAML.

## License

MIT. See [LICENSE](LICENSE).
