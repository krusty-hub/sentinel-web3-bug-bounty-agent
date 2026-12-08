# Self-hosting SENTINEL

## Local (no Docker)

Requires Python 3.12 or newer. The core is standard library only.

```bash
git clone https://github.com/krusty-hub/sentinel-web3-bug-bounty-agent
cd sentinel-web3-bug-bounty-agent
PYTHONPATH=src python3 -m sentinel demo sentinel-demo
PYTHONPATH=src python3 -m sentinel tools doctor
```

Or install the package:

```bash
pip install .
sentinel --help
```

## Configuration

Copy `.env.example` to `.env` and fill only the keys you use. Every client
reports a missing-key status instead of pretending to work. Check what is
configured and which external tools are present:

```bash
sentinel tools doctor
```

Optional external tools, detected at runtime and never required for the
core: Slither, Aderyn, Halmos, Foundry (forge, cast, anvil), ffuf, nuclei,
gitleaks, trufflehog. Burp Suite Pro integration goes through its MCP
server; see `examples/mcp.json`.

## Docker Compose with scope egress enforcement

1. Put your scope file at `data/scope.json`.
2. `docker compose up --build`
3. The sentinel service has no direct internet route. Its only egress is
   the egress-proxy service, which allows hosts in the scope file and
   refuses and logs everything else.

## Running an engagement

```bash
sentinel init ./engagement --scope scope.json
sentinel recon --scope scope.json --db engagement/sentinel.db
sentinel map --scope scope.json --db engagement/sentinel.db --bundle app.js
sentinel hunt-web3 --scope scope.json --db engagement/sentinel.db \
  --contract Vault.sol
sentinel validate --db engagement/sentinel.db
sentinel report --db engagement/sentinel.db --finding-id 1 \
  --platform immunefi
sentinel dashboard --db engagement/sentinel.db
```

Active Web2 testing additionally requires `--authorized-active`, a base URL
inside scope, and operator owned session headers. Submission adapters are
dry-run by default; real submission requires `--human-approved` and
platform credentials in the environment.

## Data and privacy

Findings, PoCs, and the TIG stay on your machine. Nothing leaves the local
environment unless you explicitly submit a report or enable a cloud LLM
backend. Use Ollama for air-gapped reasoning.
