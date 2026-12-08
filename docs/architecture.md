# SENTINEL architecture

SENTINEL is a hierarchical multi-agent bug bounty researcher. Eight agents
share one structured store, the Target Intelligence Graph (TIG). Agents do
not call each other; each reads from and writes to the TIG, and the
Orchestrator sequences phases and owns scope, task queue, and cost budget.

## Agents

| Agent | Phase | Reads from TIG | Writes to TIG |
| --- | --- | --- | --- |
| Orchestrator | all | scope, tasks, costs | phase, tasks, audit |
| RECON | 0 | scope | Protocol Intelligence Sheet, hypotheses |
| MAPPER | 1 | intelligence sheet, local inputs | surface map, endpoint nodes |
| WEB2 Hunter | 2 | surface map, sessions | unvalidated Web2 findings |
| WEB3 Hunter | 3 | contract source, sheet | unvalidated contract findings |
| VALIDATOR | 4 | findings, PoC results | decisions, human review queue |
| REPORTER | 5 | validated findings | platform reports |
| MEMORY | continuous | findings | cross-engagement links, fingerprints |

WEB2 and WEB3 hunters run concurrently (asyncio, thread pool) once mapping
completes. Any agent can restart without losing context because state lives
in the TIG (SQLite property graph: nodes, edges, findings, tasks, costs,
human review queue, audit log, key-value artifacts). The TIG exports to
JSON and GraphML at any point.

## Safety model

- Deny by default scope: domains, contracts, chains (including Solana
  program identifiers) must be explicitly in scope. Every HTTP action goes
  through the scope-checked client; refusals raise and are audit logged.
- Active testing requires an explicit authorized flag plus scope match.
  Rate limit defaults to 1 request per second per domain with jitter and
  User-Agent rotation.
- Dual-account testing uses only operator supplied sessions. Discovered
  credentials are documented as findings and never used.
- No real transaction signing. Foundry validation runs local fork tests
  only, never broadcast.
- Docker deployment routes egress through a scope allowlist proxy, so
  out-of-scope requests are dropped at the network layer.
- Validation gate: no PoC evidence, no report. Confidence under 70 percent
  and all Critical findings route to the human review queue.
- Platform submission adapters are dry-run by default and require an
  explicit human approval flag plus operator credentials.

## Layers

- Recon clients: crt.sh, Wayback CDX, GitHub, Etherscan, Blockscout,
  Sourcify, DefiLlama, Shodan, Censys, SecurityTrails, Solodit, JSON-RPC
  proxy slot inspection (EIP-1967, EIP-1822, beacon), decompiler adapter,
  local bytecode selector extraction. Missing API keys report an honest
  unconfigured status.
- Mapper: JS bundle routes/params/roles/websockets/third parties, OpenAPI,
  GraphQL introspection, auth flow state machines, subdomain permutations,
  scope-gated endpoint fuzzing, ffuf/nuclei adapters, ABI and Solidity
  surface mapping, timelock and governance detection.
- Web2 hunter: BOLA, BFLA, JWT toolkit, CORS, cloud storage permutations,
  Supabase/Firebase classification, debug paths, auth/session checks, SIWE
  validation, benign-marker injection differentials, race harness.
- Web3 hunter: Solidity parser with call graph and state read/write
  approximations, custom detectors, Slither/Aderyn/Halmos/Foundry adapters
  that parse real tool output when binaries exist, LLM business-logic layer
  (Claude, OpenAI, or Ollama) with cost tracking.
- Memory: local hashing/TF-IDF embeddings, semantic similarity,
  cross-protocol hypothesis transfer, protocol fingerprints, false-positive
  cache, bounty yield index, curated knowledge packs.

## Extensibility

- Detector plugins: Python modules with a standard interface, loaded from a
  directory or the `sentinel.detectors` entrypoint group.
- MCP: JSON-RPC over stdio client for Burp, Etherscan, Foundry, and browser
  MCP servers, plus a SENTINEL MCP server exposing scope check, TIG export,
  and memory search.
- Custom scope templates and program rules live in the scope file
  (`rules`, `rewards`, `platform` fields) and `examples/scope-templates/`.
