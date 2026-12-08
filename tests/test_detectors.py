import unittest
from pathlib import Path

from sentinel.abi import parse_abi
from sentinel.secrets import classify_bundle, redact
from sentinel.solidity import analyze_solidity

EXAMPLES = Path(__file__).parent.parent / "examples"


class SolidityDetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = analyze_solidity(
            (EXAMPLES / "contracts/VulnerableVault.sol").read_text(),
            "VulnerableVault.sol")
        cls.safe = analyze_solidity(
            (EXAMPLES / "contracts/SafeVault.sol").read_text(),
            "SafeVault.sol")
        cls.detectors = {f.detector for f in cls.vuln}

    def test_all_detectors_fire_on_vulnerable(self):
        for expected in ("unprotected-initializer", "tx-origin-auth",
                         "unchecked-call", "delegatecall",
                         "unguarded-selfdestruct",
                         "missing-zero-address-check",
                         "unsafe-erc20-transfer"):
            self.assertIn(expected, self.detectors)

    def test_safe_contract_has_no_findings(self):
        self.assertEqual(self.safe, [])

    def test_confidence_in_range(self):
        for f in self.vuln:
            self.assertGreater(f.confidence, 0)
            self.assertLessEqual(f.confidence, 1)

    def test_guarded_initializer_not_flagged(self):
        src = ("contract C { address owner; "
               "function initialize(address o) public initializer { owner = o; } }")
        self.assertEqual(analyze_solidity(src), [])

    def test_checked_call_not_flagged(self):
        src = ("contract C { function f(address t) public { "
               "(bool ok,) = t.call(\"\"); require(ok); } }")
        self.assertNotIn("unchecked-call",
                         {f.detector for f in analyze_solidity(src)})

    def test_commented_code_not_flagged(self):
        src = ("contract C { // function initialize(address o) public {}\n"
               " function f() public pure returns (uint) { return 1; } }")
        self.assertEqual(analyze_solidity(src), [])


class SecretClassifierTests(unittest.TestCase):
    def test_bundle_classification_and_redaction(self):
        text = (EXAMPLES / "bundle.js").read_text()
        hits = classify_bundle(text)
        by_kind = {h.kind: h for h in hits}
        self.assertEqual(by_kind["stripe_secret_key"].classification, "secret")
        self.assertEqual(by_kind["stripe_publishable_key"].classification, "public")
        for hit in hits:
            self.assertNotIn("qwertysecretkey", hit.redacted)
            self.assertNotIn("aGVsbG8td29ybGQ", hit.redacted)

    def test_placeholder_ignored(self):
        hits = classify_bundle('const api_key = "your_api_key_here";')
        self.assertEqual(hits, [])

    def test_public_env_name(self):
        hits = classify_bundle('const NEXT_PUBLIC_KEY = "abcdefgh12345678";')
        self.assertEqual(hits[0].classification, "public")

    def test_hex64_needs_key_context(self):
        hex64 = "0123456789abcdef" * 4
        self.assertEqual(classify_bundle(f'const hash = "{hex64}";'), [])
        hits = classify_bundle(f'const privateKey = "{hex64}";')
        self.assertTrue(any(h.kind == "possible_private_key" for h in hits))

    def test_redact_short(self):
        self.assertEqual(redact("abc"), "***")


class AbiTests(unittest.TestCase):
    def test_enumeration(self):
        funcs = parse_abi((EXAMPLES / "abi.json").read_text())
        self.assertEqual([f.name for f in funcs],
                         ["deposit", "balanceOf", "setTreasury"])
        self.assertTrue(funcs[0].is_payable)
        self.assertFalse(funcs[1].is_write)
        self.assertTrue(funcs[2].privileged_hint)
        self.assertEqual(funcs[1].signature, "balanceOf(address)")

    def test_compiler_output_dict(self):
        funcs = parse_abi({"abi": [{"type": "function", "name": "f",
                                     "inputs": [], "stateMutability": "view"}]})
        self.assertEqual(funcs[0].signature, "f()")

    def test_tuple_canonical_type(self):
        funcs = parse_abi([{"type": "function", "name": "g", "inputs": [
            {"type": "tuple[]", "components": [
                {"type": "address"}, {"type": "uint256"}]}],
            "stateMutability": "nonpayable"}])
        self.assertEqual(funcs[0].signature, "g((address,uint256)[])")

    def test_invalid_abi_rejected(self):
        with self.assertRaises(ValueError):
            parse_abi({"nope": []})


if __name__ == "__main__":
    unittest.main()
