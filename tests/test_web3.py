import unittest
from unittest import mock

from sentinel import tool_adapters
from sentinel.contract_analysis import (
    analyze_contracts,
    parse_solidity,
    rank_hypotheses,
    run_detectors,
)
from sentinel.llm import (
    CostTracker,
    LLMClient,
    LLMConfig,
    build_reasoning_prompt,
    parse_llm_findings,
)
from sentinel.models import Finding
from sentinel.tool_adapters import (
    doctor,
    generate_foundry_poc,
    generate_halmos_invariants,
    parse_aderyn_json,
    parse_forge_output,
    parse_halmos_output,
    parse_slither_json,
    run_forge_test,
    run_halmos,
    run_slither,
)
from sentinel.validation import (
    ValidationGate,
    blast_radius,
    map_severity,
    quantify_impact,
    replay_web2,
    validate_with_foundry,
)

VULNERABLE = """
pragma solidity ^0.8.20;
contract Vuln is Ownable {
    address public owner;
    address public validator;
    address public feed;
    address public pair;
    address public token;
    address public router;
    uint256 public totalAssets;
    uint256 public totalLiabilities;
    mapping(address => uint256) public balances;
    address[] public path;

    event Deposit(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner || true, "not owner");
        _;
    }
    modifier onlyAdmin() {
        _;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        helper();
        emit Deposit(msg.sender, msg.value);
    }
    function helper() internal {}
    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }
    function getPrice() public view returns (uint256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return uint256(answer);
    }
    function collateralValue(address user) public view returns (uint256) {
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        return balances[user] * r1 / r0;
    }
    function claimRewards() external {
        uint256 reward = balances[msg.sender];
        token.transfer(msg.sender, reward);
    }
    function upgradeTo(address impl) external {
        _upgradeTo(impl);
    }
    function _upgradeTo(address impl) internal {}
    function bridgeUnlock(bytes32 hash, uint8 v, bytes32 r, bytes32 s,
                          uint256 amount) external {
        address signer = ecrecover(hash, v, r, s);
        require(signer == validator, "bad signer");
        token.transfer(msg.sender, amount);
    }
    function swapTokens(uint256 amountIn) external {
        router.swapExactTokensForTokens(amountIn, 0, path, msg.sender,
                                        block.timestamp);
    }
    function approveSpender(address spender, uint256 amount) external {
        token.approve(spender, amount);
    }
    function execute(address target, bytes calldata data) external {
        target.delegatecall(data);
    }
    function kill() external {
        selfdestruct(payable(msg.sender));
    }
    function admin() external {
        require(tx.origin == owner, "not owner");
    }
}
"""

SAFE = """
pragma solidity ^0.8.20;
contract Safe is Pausable {
    address public owner;
    address public guardian;
    address public validator;
    address public feed;
    address public token;
    address public router;
    address public implementation;
    uint256 public totalAssets;
    uint256 public totalLiabilities;
    uint256 public threshold;
    bool public paused;
    bytes32 public DOMAIN_SEPARATOR;
    mapping(address => uint256) public balances;
    mapping(address => uint256) public lastClaim;
    mapping(address => uint256) public nonces;
    address[] public path;

    event Deposit(address indexed user, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }
    modifier whenNotPaused() {
        require(!paused, "paused");
        _;
    }

    function deposit() external payable whenNotPaused {
        balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }
    function withdraw(uint256 amount) external nonReentrant whenNotPaused {
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
    function getPrice() public view returns (uint256) {
        (uint80 roundId, int256 answer, , uint256 updatedAt,
         uint80 answeredInRound) = feed.latestRoundData();
        require(updatedAt > 0 && block.timestamp - updatedAt <= 3600);
        require(answeredInRound >= roundId);
        require(answer > 0);
        return uint256(answer);
    }
    function collateralValue(address user) public view returns (uint256) {
        return balances[user] * getPrice();
    }
    function claimRewards() external whenNotPaused {
        require(block.timestamp >= lastClaim[msg.sender] + 7 days);
        lastClaim[msg.sender] = block.timestamp;
        token.transfer(msg.sender, balances[msg.sender]);
    }
    function upgradeTo(address impl) external onlyOwner {
        _upgradeTo(impl);
    }
    function _upgradeTo(address impl) internal {}
    function bridgeUnlock(bytes32 hash, uint256 nonce, uint8 v,
                          bytes32 r, bytes32 s, uint256 amount) external {
        bytes32 digest = keccak256(abi.encode(DOMAIN_SEPARATOR, hash, nonce));
        require(nonces[msg.sender] == nonce, "bad nonce");
        nonces[msg.sender] = nonce + 1;
        address signer = ecrecover(digest, v, r, s);
        uint256 validCount = signer == validator ? 1 : 0;
        require(validCount >= threshold, "below threshold");
        token.transfer(msg.sender, amount);
    }
    function swapTokens(uint256 amountIn, uint256 amountOutMin,
                        uint256 deadline) external {
        router.swapExactTokensForTokens(amountIn, amountOutMin, path,
                                        msg.sender, deadline);
    }
    function approveSpender(address spender, uint256 amount) external {
        token.approve(spender, 0);
        token.approve(spender, amount);
    }
    function execute(bytes calldata data) external onlyOwner {
        implementation.delegatecall(data);
    }
    function kill() external onlyOwner {
        selfdestruct(payable(msg.sender));
    }
    function admin() external view {
        require(msg.sender == owner, "not owner");
    }
    function pause() external onlyOwner {
        paused = true;
    }
}
"""

EXPECTED_DETECTORS = {
    "reentrancy", "oracle-staleness", "flash-loan-spot-price",
    "reward-same-tx", "upgrade-auth", "bridge-single-signer",
    "mev-slippage-deadline", "access-control-modifier-flaw",
    "erc20-approve-race", "delegatecall-user-input",
    "unguarded-selfdestruct", "tx-origin-auth", "signature-replay",
    "missing-pause-guardian",
}


def make_finding(severity="high", confidence=0.9, detector="reentrancy",
                 component="Vault.sol:Vuln.withdraw (line 1)"):
    return Finding(
        title="Test finding", severity=severity, cwe="CWE-841",
        component=component, root_cause="root cause",
        impact="impact", remediation="fix it", confidence=confidence,
        detector=detector)


class ParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = parse_solidity(VULNERABLE)
        cls.contract = cls.model.contract("Vuln")

    def test_contract_structure(self):
        self.assertEqual(self.contract.inherits, ["Ownable"])
        var_names = {v.name for v in self.contract.state_vars}
        self.assertTrue({"owner", "balances", "totalAssets", "path"}
                        <= var_names)
        self.assertEqual([e.name for e in self.contract.events], ["Deposit"])
        self.assertEqual(
            {m.name for m in self.contract.modifiers_defined},
            {"onlyOwner", "onlyAdmin"})

    def test_function_attributes(self):
        withdraw = self.contract.function("withdraw")
        self.assertEqual(withdraw.visibility, "external")
        self.assertEqual(withdraw.mutability, "nonpayable")
        deposit = self.contract.function("deposit")
        self.assertEqual(deposit.mutability, "payable")
        safe_withdraw = parse_solidity(SAFE).contract("Safe") \
            .function("withdraw")
        self.assertIn("nonReentrant", safe_withdraw.modifiers)
        self.assertIn("whenNotPaused", safe_withdraw.modifiers)

    def test_call_graph_and_external_calls(self):
        self.assertIn("helper", self.model.call_graph["Vuln.deposit"])
        kinds = {c.kind for c in self.model.external_calls}
        self.assertTrue({"call", "delegatecall", "latestRoundData",
                         "getReserves", "approve"} <= kinds)

    def test_data_flow(self):
        self.assertIn("balances",
                      self.model.data_flow["Vuln.withdraw"]["writes"])
        self.assertIn("balances",
                      self.model.data_flow["Vuln.deposit"]["writes"])
        self.assertIn("balances",
                      self.model.data_flow["Vuln.claimRewards"]["reads"])


class DetectorTests(unittest.TestCase):
    def test_all_new_detectors_fire_on_vulnerable(self):
        findings = run_detectors(parse_solidity(VULNERABLE))
        self.assertTrue(EXPECTED_DETECTORS <= {f.detector for f in findings},
                        {f.detector for f in findings})

    def test_safe_contract_has_no_new_findings(self):
        findings = run_detectors(parse_solidity(SAFE))
        self.assertEqual(findings, [],
                         [(f.detector, f.title) for f in findings])

    def test_findings_are_complete(self):
        for finding in run_detectors(parse_solidity(VULNERABLE)):
            self.assertTrue(finding.root_cause)
            self.assertTrue(finding.cwe.startswith("CWE-"))
            self.assertTrue(finding.remediation)
            self.assertGreater(finding.confidence, 0)
            self.assertLessEqual(finding.confidence, 1)

    def test_balanceof_spot_price(self):
        src = ("contract C { address token; "
               "function priceOf() public view returns (uint256) { "
               "return token.balanceOf(address(this)); } }")
        detectors = {f.detector for f in run_detectors(parse_solidity(src))}
        self.assertIn("flash-loan-spot-price", detectors)

    def test_analyze_contracts_merges_and_dedupes(self):
        findings = analyze_contracts({"Vuln.sol": VULNERABLE})
        detectors = [f.detector for f in findings]
        # Existing solidity.py classes are present exactly once each.
        self.assertEqual(detectors.count("tx-origin-auth"), 1)
        self.assertEqual(detectors.count("unguarded-selfdestruct"), 1)
        delegate = [d for d in detectors if "delegatecall" in d]
        self.assertEqual(len(delegate), 1)
        self.assertIn("reentrancy", detectors)

    def test_cross_validation_boosts_confidence(self):
        base = analyze_contracts({"Vuln.sol": VULNERABLE})
        base_conf = next(f.confidence for f in base
                         if f.detector == "reentrancy")
        tool = make_finding(detector="reentrancy-eth",
                            component="Vuln.sol:withdraw (line 20)")
        tool.confidence = 0.9
        unmatched = make_finding(detector="weak-prng",
                                 component="Other.sol:random (line 2)")
        merged = analyze_contracts({"Vuln.sol": VULNERABLE},
                                   tool_findings=[tool, unmatched])
        boosted = next(f for f in merged if f.detector == "reentrancy")
        self.assertGreater(boosted.confidence, base_conf)
        self.assertIn("cross-validated", boosted.evidence)
        self.assertEqual(
            len([f for f in merged if f.detector == "reentrancy"]), 1)
        self.assertIn("weak-prng", {f.detector for f in merged})

    def test_ranking(self):
        critical = make_finding("critical", 0.9)
        low = make_finding("low", 0.9)
        ranked = rank_hypotheses([low, critical], tvl_usd=2_000_000,
                                 bounty_cap_usd=1_000_000)
        self.assertIs(ranked[0]["finding"], critical)
        self.assertEqual(ranked[0]["value_at_risk_usd"], 1_000_000)
        self.assertAlmostEqual(ranked[0]["score"], 0.9)
        self.assertGreater(ranked[0]["score"], ranked[1]["score"])


SLITHER_FIXTURE = {
    "success": True,
    "error": None,
    "results": {"detectors": [{
        "check": "reentrancy-eth",
        "impact": "High",
        "confidence": "Medium",
        "description": "Reentrancy in Vault.withdraw()",
        "elements": [{
            "name": "withdraw",
            "type": "function",
            "source_mapping": {"filename_short": "Vault.sol",
                               "lines": [42]},
        }],
    }, {
        "check": "tx-origin",
        "impact": "Medium",
        "confidence": "High",
        "description": "tx.origin used in Vault.admin()",
        "elements": [],
    }]},
}

ADERYN_FIXTURE = {
    "issues": {
        "high": {"issues": [{
            "title": "Reentrancy",
            "description": "State changed after external call",
            "detector_name": "reentrancy",
            "instances": [{"contract_path": "src/Vault.sol", "line_no": 42}],
        }]},
        "low": {"issues": [{
            "title": "Centralization risk",
            "description": "Owner can pause",
            "detector_name": "centralization",
            "instances": [{"contract_path": "src/Vault.sol", "line_no": 7},
                          {"contract_path": "src/Token.sol", "line_no": 9}],
        }]},
    }
}


class ToolAdapterTests(unittest.TestCase):
    def test_parse_slither(self):
        findings = parse_slither_json(SLITHER_FIXTURE)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].confidence, 0.7)
        self.assertIn("Vault.sol:withdraw", findings[0].component)
        self.assertIn("line 42", findings[0].component)
        self.assertEqual(findings[1].cwe, "CWE-477")

    def test_parse_aderyn(self):
        findings = parse_aderyn_json(ADERYN_FIXTURE)
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("line 42", findings[0].component)
        self.assertEqual(findings[1].severity, "low")

    def test_parse_halmos(self):
        output = ("[PASS] check_solvency()\n"
                  "[FAIL] check_access_control_withdraw(address)\n"
                  "Counterexample: caller=0x1234 amount=5\n")
        results = parse_halmos_output(output)
        self.assertEqual(len(results), 2)
        self.assertTrue(results[0]["passed"])
        self.assertFalse(results[1]["passed"])
        self.assertIn("0x1234", results[1]["counterexample"])

    def test_parse_forge(self):
        output = ("Ran 2 tests\n"
                  "[PASS] test_exploit_reentrancy() (gas: 123_456)\n"
                  "[FAIL: assertion failed] test_other() (gas: 999)\n")
        results = parse_forge_output(output)
        self.assertEqual(len(results), 2)
        self.assertTrue(results[0]["passed"])
        self.assertEqual(results[0]["gas"], 123456)
        self.assertFalse(results[1]["passed"])

    def test_doctor_missing_tools_honest(self):
        with mock.patch.object(tool_adapters.shutil, "which",
                               return_value=None):
            statuses = doctor()
        self.assertEqual(set(statuses), set(tool_adapters.TOOLS))
        for status in statuses.values():
            self.assertFalse(status.available)
            self.assertIn("not found", status.detail)

    def test_doctor_present_tool_probes_version(self):
        with mock.patch.object(tool_adapters.shutil, "which",
                               side_effect=lambda name:
                               "/bin/echo" if name == "forge" else None):
            statuses = doctor()
        self.assertTrue(statuses["forge"].available)
        self.assertEqual(statuses["forge"].path, "/bin/echo")
        self.assertFalse(statuses["slither"].available)

    def test_runners_unavailable_never_raise(self):
        with mock.patch.object(tool_adapters.shutil, "which",
                               return_value=None):
            for result in (run_slither("x.sol"), run_halmos("."),
                           run_forge_test(".", "test_x"),
                           tool_adapters.run_aderyn(".")):
                self.assertEqual(result["status"], "unavailable")
                self.assertEqual(result["findings"], [])
                self.assertIn("not found", result["detail"])

    def test_halmos_generation(self):
        source = generate_halmos_invariants(parse_solidity(SAFE))
        self.assertIn("check_access_control_withdraw", source)
        self.assertIn("check_solvency", source)
        self.assertIn("check_authorization", source)
        self.assertIn("vm.assume(caller != owner)", source)
        self.assertIn("totalAssets() >= target.totalLiabilities()", source)

    def test_foundry_poc_generation(self):
        source = generate_foundry_poc(
            make_finding(), "Vuln", fork_block=19_000_000,
            rpc_env_var="MAINNET_RPC_URL")
        self.assertIn("contract VulnPoCTest is Test", source)
        self.assertIn('vm.envString("MAINNET_RPC_URL")', source)
        self.assertIn("19000000", source)
        self.assertIn("function test_exploit_reentrancy()", source)
        self.assertIn("assertGt(attacker.balance", source)


class LLMTests(unittest.TestCase):
    def test_config_from_env(self):
        cfg = LLMConfig.from_env({
            "SENTINEL_LLM_BACKEND": "openai",
            "OPENAI_API_KEY": "sk-test",
            "SENTINEL_LLM_MODEL": "custom-model",
            "SENTINEL_LLM_INPUT_COST_PER_1K": "0.01",
        })
        self.assertEqual(cfg.backend, "openai")
        self.assertEqual(cfg.model, "custom-model")
        self.assertTrue(cfg.available)
        self.assertEqual(cfg.input_cost_per_1k, 0.01)

    def test_claude_mock_transport(self):
        calls = []

        def transport(url, headers, body):
            calls.append((url, headers, body))
            return 200, {
                "content": [{"type": "text", "text": "[]"}],
                "usage": {"input_tokens": 1000, "output_tokens": 500},
            }

        cfg = LLMConfig(backend="claude", anthropic_api_key="key",
                        input_cost_per_1k=3.0, output_cost_per_1k=15.0)
        result = LLMClient(cfg, transport).complete("sys", "user")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["text"], "[]")
        self.assertEqual(result["input_tokens"], 1000)
        self.assertAlmostEqual(result["cost_usd"], 3.0 + 7.5)
        url, headers, body = calls[0]
        self.assertIn("anthropic.com", url)
        self.assertEqual(headers["x-api-key"], "key")
        self.assertEqual(body["system"], "sys")

    def test_openai_mock_transport(self):
        def transport(url, headers, body):
            self.assertIn("openai.com", url)
            self.assertEqual(headers["Authorization"], "Bearer key")
            self.assertEqual(body["messages"][0]["role"], "system")
            return 200, {
                "choices": [{"message": {"content": "hello"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }

        cfg = LLMConfig(backend="openai", openai_api_key="key")
        result = LLMClient(cfg, transport).complete("s", "u")
        self.assertEqual(result["text"], "hello")
        self.assertEqual(result["output_tokens"], 5)

    def test_ollama_mock_transport(self):
        def transport(url, headers, body):
            self.assertEqual(url, "http://gpu-box:11434/api/chat")
            self.assertFalse(body["stream"])
            return 200, {"message": {"content": "local"},
                         "prompt_eval_count": 7, "eval_count": 3}

        cfg = LLMConfig(backend="ollama",
                        ollama_host="http://gpu-box:11434/")
        result = LLMClient(cfg, transport).complete("s", "u")
        self.assertEqual(result["text"], "local")
        self.assertEqual(result["input_tokens"], 7)

    def test_missing_key_unavailable_no_call(self):
        def transport(url, headers, body):
            raise AssertionError("transport must not be called")

        cfg = LLMConfig(backend="claude", anthropic_api_key="")
        result = LLMClient(cfg, transport).complete("s", "u")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["text"], "")
        self.assertIn("ANTHROPIC_API_KEY", result["detail"])

    def test_http_error_reported(self):
        cfg = LLMConfig(backend="openai", openai_api_key="bad")
        result = LLMClient(
            cfg, lambda u, h, b: (401, {"error": {"message": "nope"}})
        ).complete("s", "u")
        self.assertEqual(result["status"], "error")
        self.assertIn("401", result["detail"])

    def test_prompt_structure(self):
        prompt = build_reasoning_prompt(
            {"protocol": "Vault", "tvl_usd": 1000},
            parse_solidity(VULNERABLE).summary(),
            "knowledge pack text")
        self.assertIn("JSON array", prompt["system"])
        self.assertIn("Vault", prompt["user"])
        self.assertIn("knowledge pack text", prompt["user"])
        self.assertIn("withdraw", prompt["user"])

    def test_parse_llm_findings_fenced_and_invalid(self):
        text = """Here is the result:
        ```json
        [{"title": "Reentrancy", "severity": "high", "cwe": "CWE-841",
          "component": "Vuln.withdraw", "root_cause": "call before write",
          "impact": "drain", "remediation": "CEI", "confidence": 1.5,
          "poc_steps": ["call withdraw"]},
         {"title": "Missing root", "severity": "high"},
         {"title": "Bad severity", "severity": "severe",
          "root_cause": "x"}]
        ```
        Done."""
        findings = parse_llm_findings(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].confidence, 1.0)
        self.assertEqual(findings[0].detector, "llm-reasoning")
        self.assertEqual(parse_llm_findings("no json here"), [])

    def test_cost_tracker(self):
        tracker = CostTracker(budget_cap_usd=1.0)
        tracker.record("reasoning", "claude", 1000, 500, 0.40)
        tracker.record("reasoning", "claude", 500, 250, 0.20)
        tracker.record("triage", "openai", 100, 50, 0.05)
        totals = tracker.totals()
        self.assertEqual(totals["by_phase"]["reasoning"]["calls"], 2)
        self.assertAlmostEqual(totals["total_cost_usd"], 0.65)
        self.assertTrue(tracker.within_budget())
        self.assertTrue(tracker.check_budget(0.30)["allowed"])
        self.assertFalse(tracker.check_budget(0.50)["allowed"])


class ValidationTests(unittest.TestCase):
    def test_severity_mapping_downgrades(self):
        critical = make_finding("critical")
        # Below immunefi critical threshold.
        mapped = map_severity(critical, "immunefi", tvl_usd=10_000_000,
                              impact_usd=50_000)
        self.assertEqual(mapped["mapped"], "high")
        # Meets threshold and TVL share.
        mapped = map_severity(critical, "immunefi", tvl_usd=1_000_000,
                              impact_usd=200_000)
        self.assertEqual(mapped["mapped"], "critical")
        # Meets dollar threshold but immaterial share of TVL.
        mapped = map_severity(critical, "sherlock", tvl_usd=100_000_000,
                              impact_usd=200_000)
        self.assertEqual(mapped["mapped"], "high")
        # Small impact downgrades stepwise.
        mapped = map_severity(make_finding("high"), "hackenproof",
                              impact_usd=100)
        self.assertEqual(mapped["mapped"], "low")
        # Unknown impact is kept but flagged unverified.
        mapped = map_severity(critical, "hackerone")
        self.assertEqual(mapped["mapped"], "critical")
        self.assertIn("unverified", mapped["reasons"][0])
        with self.assertRaises(ValueError):
            map_severity(critical, "unknown-platform")

    def test_quantify_impact(self):
        result = quantify_impact(make_finding("critical"),
                                 tvl_usd=1_000_000,
                                 extractable_usd=2_000_000,
                                 precondition="flash_loan")
        self.assertEqual(result["extractable_usd"], 1_000_000)
        self.assertTrue(result["extractable_capped_at_tvl"])
        self.assertAlmostEqual(result["expected_loss_usd"], 900_000)
        self.assertEqual(result["severity_hint"], "critical")
        estimated = quantify_impact(make_finding("high"),
                                    tvl_usd=1_000_000)
        self.assertEqual(estimated["extractable_usd"], 250_000)
        self.assertIn("estimated", estimated["basis"])

    def test_blast_radius(self):
        result = blast_radius(make_finding("critical"),
                              tvl_usd=1_000_000,
                              extractable_usd=800_000,
                              affected_users=500)
        self.assertEqual(result["level"], "protocol-wide")
        self.assertIn("500 users", result["summary"])

    def test_validation_gate_matrix(self):
        gate = ValidationGate()
        passing = {"status": "ok", "passed": True,
                   "results": [{"name": "test_x", "passed": True}]}
        self.assertEqual(
            gate.validate_finding(make_finding(), passing,
                                  duplicate=True)["decision"],
            "discarded")
        self.assertEqual(
            gate.validate_finding(make_finding(), None)["decision"],
            "parked")
        self.assertEqual(
            gate.validate_finding(
                make_finding(),
                {"status": "unavailable", "detail": "forge missing"}
            )["decision"], "parked")
        self.assertEqual(
            gate.validate_finding(make_finding(),
                                  {"status": "ok", "passed": False}
                                  )["decision"], "parked")
        low_conf = gate.validate_finding(make_finding(confidence=0.5),
                                         passing)
        self.assertEqual(low_conf["decision"], "human_review")
        self.assertFalse(low_conf["validated"])
        critical = gate.validate_finding(make_finding("critical"), passing)
        self.assertEqual(critical["decision"], "human_review")
        self.assertTrue(critical["validated"])
        self.assertIn("critical_human_review", critical["flags"])
        validated = gate.validate_finding(make_finding(), passing)
        self.assertEqual(validated["decision"], "validated")
        self.assertTrue(validated["validated"])

    def test_validate_with_foundry_unavailable_parks(self):
        def runner(project_dir, test_name, timeout=600.0):
            return {"status": "unavailable", "findings": [], "results": [],
                    "detail": "forge not found on PATH"}

        result = validate_with_foundry(make_finding(), ".", "test_x",
                                       runner=runner)
        self.assertEqual(result["decision"], "parked")
        self.assertIn("forge not found", result["reasons"][0])

    def test_validate_with_foundry_passing_validates(self):
        def runner(project_dir, test_name, timeout=600.0):
            return {"status": "ok", "passed": True,
                    "results": [{"name": test_name, "passed": True}],
                    "detail": "1/1 tests passed"}

        result = validate_with_foundry(make_finding(), ".", "test_x",
                                       runner=runner)
        self.assertEqual(result["decision"], "validated")

    def test_replay_web2_blocked_without_authorization(self):
        calls = []
        result = replay_web2(
            lambda spec: calls.append(spec),
            {"url": "https://example.com/admin",
             "expected_marker": "secret"},
            scope=["example.com"], authorized=False)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(calls, [])

    def test_replay_web2_out_of_scope(self):
        result = replay_web2(
            lambda spec: {"status": 200, "body": "secret"},
            {"url": "https://evil.example.net/admin",
             "expected_marker": "secret"},
            scope=["example.com"], authorized=True)
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["reproduced"])

    def test_replay_web2_clean_session_reproduces(self):
        seen = {}

        def client(spec):
            seen.update(spec)
            return {"status": 200, "body": "welcome admin secret-data"}

        result = replay_web2(
            client,
            {"method": "GET", "url": "https://app.example.com/admin",
             "headers": {"Cookie": "session=original",
                         "Authorization": "Bearer original",
                         "Accept": "text/html"},
             "expected_marker": "secret-data", "expected_status": 200},
            clean_session_headers={"Cookie": "session=clean"},
            scope=["example.com"], authorized=True)
        self.assertEqual(result["status"], "replayed")
        self.assertTrue(result["reproduced"])
        self.assertTrue(result["marker_found"])
        self.assertEqual(seen["headers"]["Cookie"], "session=clean")
        self.assertNotIn("Authorization", seen["headers"])
        self.assertEqual(seen["headers"]["Accept"], "text/html")

    def test_replay_web2_marker_absent(self):
        result = replay_web2(
            lambda spec: {"status": 403, "body": "forbidden"},
            {"url": "https://example.com/admin",
             "expected_marker": "secret-data", "expected_status": 200},
            scope=["example.com"], authorized=True)
        self.assertFalse(result["reproduced"])
        self.assertFalse(result["marker_found"])


if __name__ == "__main__":
    unittest.main()
