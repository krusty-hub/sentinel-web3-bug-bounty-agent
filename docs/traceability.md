# Blueprint traceability matrix

Every blueprint requirement mapped to implementation, tests, and honest
external dependencies. "Mocked" means the client is real code tested with a
mocked transport or local fixture, not live-tested against the production
service.

## Agents and architecture

| Blueprint item | Implementation | Tests |
| --- | --- | --- |
| 8 agents, TIG-only communication | `agents.py`, `orchestrator.py`, `tig.py` | `test_agents_cli.py` |
| Async orchestrator, task queue, phase machine | `orchestrator.py` (asyncio, parallel hunters) | `test_agents_cli.py`, `test_pipeline.py` |
| Cost tracker, budget | `tig.py` costs, `llm.py` CostTracker, orchestrator budget | `test_web3.py`, `test_agents_cli.py` |
| Audit log every action | `tig.py` audit_log, agents audit each phase | `test_agents_cli.py` |
| Human review queue | `tig.py` human_review, validator routing, `sentinel review` | `test_agents_cli.py`, `test_web3.py` |
| Terminal dashboard | `dashboard.py`, `sentinel dashboard/status --watch` | `test_agents_cli.py` |
| TIG export JSON and GraphML | `tig.py` export/export_graphml, `sentinel export` | `test_agents_cli.py` |

## FR-1 Scope management

| Item | Implementation | Tests |
| --- | --- | --- |
| Immunefi JSON, HackenProof YAML, plain text, manual CLI | `scope.py` parsers incl. asset lists, CLI flags | `test_scope.py`, `test_agents_cli.py` |
| Deny-by-default enforcement every action | `scope.py`, `http_client.py` scope check, egress proxy | `test_recon_mapper.py`, `test_web2.py`, `test_memory_platform.py` |
| Refuse and log out of scope | ScopeViolation plus audit entries | `test_web2.py`, `test_agents_cli.py` |
| Multi-chain incl. Solana | chain map, Solana base58 program scope | `test_agents_cli.py` |
| Rate limit 1 req/s/domain, jitter, UA rotation | `ratelimit.py`, `http_client.py` | `test_ratelimit.py`, `test_recon_mapper.py` |
| Rewards, rules, known issues in scope | `scope.py` rewards/rules/platform fields | `test_agents_cli.py` |

## FR-2 Reconnaissance

| Item | Implementation | Tests | External dependency |
| --- | --- | --- | --- |
| crt.sh, SecurityTrails subdomains | `recon_clients.py` | mocked, `test_recon_mapper.py` | SecurityTrails API key |
| Shodan, Censys | `recon_clients.py` | mocked | API keys |
| Wayback CDX | `recon_clients.py` | mocked | none |
| GitHub repo analysis, secret scan, tech stack | `recon_clients.py`, `intel.py` local repo analysis | mocked plus tmp repo | optional GITHUB_TOKEN |
| Etherscan, Blockscout, Sourcify history and verification | `recon_clients.py` | mocked | Etherscan API key |
| DefiLlama TVL | `recon_clients.py` | mocked | none |
| Solodit search adapter | `recon_clients.py` | mocked | none |
| Proxy detection EIP-1967/1822/beacon via eth_getStorageAt | `recon_clients.py` detect_proxy, JsonRpcClient | fake RPC | RPC endpoint env |
| Decompilation adapter | `recon_clients.py` DecompilerClient, local selector extraction | mocked, honest unavailable | Dedaub key/endpoint |
| Protocol Intelligence Sheet JSON | `intel.py` | `test_recon_mapper.py` | per-source keys above |
| Hypothesis seeding by protocol type and anomalies | `intel.py`, `hypotheses.py` | `test_recon_mapper.py`, `test_pipeline.py` | none |

## FR-3 Attack surface mapping

| Item | Implementation | Tests |
| --- | --- | --- |
| JS bundle routes, params, roles, websockets, third parties | `mapper.py` extract_js_surface | `test_recon_mapper.py` |
| OpenAPI/Swagger parsing | `mapper.py` parse_openapi | `test_recon_mapper.py` |
| GraphQL introspection client | `mapper.py` GraphQLClient | mocked plus demo target |
| Auth flow state machines | `mapper.py` extract_auth_flows | `test_recon_mapper.py` |
| Subdomain permutations plus passive sources | `mapper.py`, recon clients | `test_recon_mapper.py` |
| Endpoint fuzzing, built-in wordlist, scope and rate gated | `mapper.py` EndpointFuzzer | mocked, refusal tested |
| ffuf and nuclei adapters | `mapper.py` run_ffuf/run_nuclei | honest unavailable when missing |
| ABI function/state/event mapping | `mapper.py` map_abi, `abi.py` | `test_recon_mapper.py`, `test_detectors.py` |
| Solidity surface, dependencies, timelock/governance | `mapper.py` map_solidity_surface | `test_recon_mapper.py` |

## FR-4 Vulnerability testing

| Item | Implementation | Tests |
| --- | --- | --- |
| BOLA/IDOR dual account | `web2.py` BolaTester | local fixture server, `test_web2.py` |
| BFLA all role levels | `web2.py` BflaTester | local fixture server |
| JWT suite: none, alg confusion, claim tamper, RS256/HS256 prep | `jwt_toolkit.py` | `test_web2.py` |
| CORS reflection, null origin, wildcard plus credentials | `web2.py` CorsTester | local fixture server |
| Cloud storage permutations, HEAD only, operator gated | `web2.py` CloudStorageChecker | gate tested, no external calls |
| Supabase/Firebase classifier, publishable keys, read only | `web2.py` SupabaseFirebaseClassifier | `test_web2.py` |
| Env var leakage classification | `secrets.py`, `web2.py` EnvLeakageClassifier | `test_detectors.py`, `test_web2.py` |
| Debug/staging paths | `web2.py` DebugPathChecker | local fixture server |
| Auth/session: logout, reset entropy, OAuth, SIWE replay | `auth_checks.py` | `test_web2.py` |
| Injection benign markers: SQLi differential, SSRF canary, stored and reflected XSS markers, DOM sink analysis, race, business logic | `web2.py` InjectionTester | local fixture server |
| Slither and Aderyn cross-validation | `tool_adapters.py`, `contract_analysis.py` | fixture JSON parsers, honest missing-tool |
| Halmos invariant generation and parsing | `tool_adapters.py` | generation plus parser fixtures |
| Custom detectors incl. blueprint list, reentrancy, oracle, flash loan, bridge, MEV | `solidity.py`, `contract_analysis.py` | `test_detectors.py`, `test_web3.py` |
| LLM business-logic reasoning, Claude/OpenAI/Ollama, cost tracking | `llm.py`, `knowledge.py` prompt pack | mocked transports, `test_web3.py` |
| Hypothesis ranking severity x likelihood x TVL cap | `contract_analysis.py` rank_hypotheses | `test_web3.py` |

## FR-5 Validation

| Item | Implementation | Tests |
| --- | --- | --- |
| Foundry fork PoC generation and runner, local only, never broadcast | `tool_adapters.py` generate_foundry_poc/run_forge_test | generation plus parser fixtures |
| Web2 replay from clean session with capture | `validation.py` replay_web2 | `test_web3.py` |
| Impact quantification USD, blast radius, preconditions | `validation.py` quantify_impact/blast_radius | `test_web3.py` |
| Severity mapping Immunefi/HackenProof/HackerOne/Sherlock | `validation.py` map_severity | `test_web3.py` |
| Downgrade, park, discard; under 70 percent and Critical to human review | `validation.py` ValidationGate, `validator.py` | gate matrix, `test_web3.py` |
| Duplicate detection TIG plus Solodit adapter | `dedupe.py`, `memory_store.py`, recon Solodit | `test_pipeline.py`, `test_memory_platform.py` |

## FR-6 Reporting

| Item | Implementation | Tests |
| --- | --- | --- |
| Platform templates Immunefi/HackenProof/HackerOne/Sherlock | `reporter.py` | `test_pipeline.py` |
| PoC artifact .sol or curl/evidence | `tool_adapters.py`, reporter evidence sections | `test_web3.py`, demo |
| Code-level fix suggestions per class | `submission.py` fix_suggestions, detector remediations | `test_memory_platform.py` |
| Triager simulation checks | `submission.py` triager_simulation | `test_memory_platform.py` |
| Submission adapters, dry-run default, human approval plus env credentials | `submission.py` | mocked transport, never submits in tests |
| Human review queue before submission | `tig.py`, validator routing | `test_agents_cli.py` |

## FR-7 Memory and knowledge

| Item | Implementation | Tests |
| --- | --- | --- |
| Long-term store with local embeddings | `memory_store.py` hashing and TF-IDF embedders | `test_memory_platform.py` |
| Cross-protocol similarity and hypothesis transfer | `memory_store.py` search/cross_protocol_hypotheses | `test_memory_platform.py` |
| Protocol fingerprints, false-positive cache, bounty yield index | `memory_store.py` | `test_memory_platform.py` |
| Dedupe across engagements | `memory_store.py` dedupe_check | `test_memory_platform.py` |
| Knowledge packs: OWASP SC Top 10, EIPs, exploit patterns | `knowledge.py` | `test_memory_platform.py` |

## NFRs, extensibility, deployment, roadmap

| Item | Implementation | Notes |
| --- | --- | --- |
| NFR-1 safety: egress scope proxy, no signing, no credential use, no other-user data | `egress_proxy.py`, `docker-compose.yml`, web2 safety gates | proxy allowlist tested locally |
| NFR-2 performance: parallel hunters, cost budget | asyncio orchestrator, budget check | wall-clock depends on target and tools |
| NFR-3 precision: PoC gate, 70 percent rule, Critical review | validation gate | false positive rate is an operational target, not claimed measured |
| NFR-4 observability: audit, export, costs, dashboard | TIG, dashboard CLI | tested |
| NFR-5 extensibility: detector plugins, MCP, scope templates, model backends | `plugins.py`, `mcp.py`, `examples/`, `llm.py` | MCP tested in-process; Burp needs Pro license |
| NFR-6 rate limiting, jitter, UA rotation | `ratelimit.py`, `http_client.py` | authorized testing only |
| Deployment: Dockerfile, compose, .env.example, self-hosting docs | repo root, `docs/self-hosting.md` | compose egress enforcement |
| Roadmap phases 1 to 4 | all layers implemented in code | live milestones (first submitted finding, ROI) depend on operator engagements and program authorization, not code |
| Solana support | scope identifiers and program scope | Anchor program analysis is out of scope for the EVM detectors |
| Benchmarking vs Code4rena | not implemented as a dataset | requires contest datasets; detector and parser fixtures cover regression instead |

| Generic source analysis for non-Solidity targets (C, C++, Go, Rust, Python, JS, TS), known-issue exclusion | `source_analysis.py`, `dedupe.py` known_issue_match | `test_source_analysis.py` |
