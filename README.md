# SENTINEL v1

Scope-safe Web3 bug bounty analysis foundation. Python 3.12, standard
library only, no pip dependencies.

SENTINEL v1 is the foundation layer of the SENTINEL blueprint: it parses
and enforces program scope, builds a persistent Target Intelligence Graph
(TIG), seeds ranked attack hypotheses, runs local static analysis, gates
findings behind a proof-of-concept requirement, deduplicates by root
cause, and renders platform-formatted Markdown reports.

## What v1 does

- **Scope parsing and hard enforcement** from JSON, a documented YAML
  subset, or plain text. Deny-by-default for domains (with wildcard and
  exclusion handling), contract addresses, and chain IDs.
- **Target Intelligence Graph** in SQLite: nodes, edges, findings, and a
  full audit log. Exportable as JSON.
- **Orchestrator phase state machine**: recon, mapping, hunting,
  validation, reporting, done. Phases cannot be skipped.
- **Passive recon from local inputs** (scope file, operator-supplied
  subdomain lists), filtered through scope rules. Certificate
  transparency via crt.sh is available only when explicitly enabled with
  `--crtsh`.
- **JS bundle secret classifier**: separates publishable keys from real
  secrets (Stripe, AWS, GitHub, Slack, JWT, PEM, assigned secrets,
  context-gated 64-hex private keys). Output is always redacted.
- **ABI function enumeration** with signatures, mutability, and
  privileged-name hints. (Selectors are not emitted: Keccak-256 is not in
  the Python standard library, and a wrong selector is worse than none.)
- **Solidity heuristic detectors** with confidence scores: unprotected
  initializer, `tx.origin` authorization, unchecked low-level call,
  unguarded/user-controlled `delegatecall`, unguarded `selfdestruct`,
  missing zero-address checks on setters, raw ERC-20 `transfer()` vs
  `safeTransfer`.
- **Hypothesis ranking** by protocol type (lending, bridge, DEX, staking,
  NFT, generic), scored by severity x likelihood.
- **Validator gate**: no PoC evidence means no report. Low confidence or
  critical severity routes to human review.
- **Duplicate detection** by normalized root-cause similarity against the
  TIG.
- **Reporter** for generic, Immunefi, HackenProof, and HackerOne heading
  styles, with severity, CWE, component, root cause, PoC steps, impact,
  and remediation.
- **Rate limiter** (per-key minimum interval, injectable clock).

## What v1 does not do

Honest limits, by design:

- No active probing, fuzzing, or exploitation of live targets.
- No Slither/Aderyn/Halmos/Foundry integration, no symbolic execution,
  no fork testing. Solidity analysis is heuristic pattern matching over
  function bodies, not compiler dataflow analysis, so both false
  positives and false negatives are possible.
- No LLM reasoning layer, no vector database, no multi-agent runtime.
  The blueprint's agent roles map to modules and phases here.
- No platform submission. Reports are local Markdown files for human
  review.
- Network access is off by default. The single exception is the opt-in
  crt.sh lookup.

## Safety guardrails

- Scope is deny-by-default and checked before anything is recorded as a
  target surface. Out-of-scope and excluded assets are filtered or
  rejected, and violations raise `ScopeViolation`.
- Discovered credentials are classified and redacted, never used,
  validated, or printed in raw form.
- Findings cannot become reports without attached PoC evidence.
- Nothing in v1 signs transactions, touches mainnet, or accesses other
  users' data.

Use SENTINEL only on programs where you are authorized to test.

## Quick start

```bash
cd sentinel
PYTHONPATH=src python -m sentinel demo /tmp/sentinel-demo
PYTHONPATH=src python -m sentinel init ./workspace
PYTHONPATH=src python -m sentinel scope-check \
  --scope examples/scope.json --domain app.example.com
PYTHONPATH=src python -m sentinel analyze \
  --scope examples/scope.json --db sentinel.db \
  --solidity examples/contracts/VulnerableVault.sol \
  --bundle examples/bundle.js \
  --abi examples/abi.json \
  --out analysis.json
PYTHONPATH=src python -m sentinel report \
  --db sentinel.db --finding-id 2 --platform immunefi \
  --poc-file poc.md --out report.md
```

Or install it: `pip install .` provides the `sentinel` command.

## Scope formats

JSON (`examples/scope.json`), YAML subset (`examples/scope.yaml`), and
plain text (`examples/scope.txt`) are equivalent. The YAML subset
supports nested maps, lists, list-of-maps, inline lists, and scalars;
anchors and multiline strings are not supported.

## Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Layout

```
src/sentinel/   package: scope, tig, orchestrator, recon, secrets, abi,
                solidity, hypotheses, validator, dedupe, reporter,
                ratelimit, cli, models
examples/       scope files, vulnerable + safe sample contracts,
                bundle fixture, ABI fixture
tests/          unittest suite
```

## License

MIT. See [LICENSE](LICENSE).
