import unittest
from pathlib import Path

from sentinel.scope import ScopeViolation, parse_scope_file, parse_scope_text

EXAMPLES = Path(__file__).parent.parent / "examples"


class ScopeParsingTests(unittest.TestCase):
    def test_json_scope(self):
        scope = parse_scope_file(EXAMPLES / "scope.json")
        self.assertEqual(scope.name, "example-protocol")
        self.assertEqual(scope.protocol_type, "lending")
        self.assertIn(8453, scope.chain_ids)
        self.assertEqual(len(scope.contracts), 2)

    def test_yaml_scope(self):
        scope = parse_scope_file(EXAMPLES / "scope.yaml")
        self.assertEqual(scope.name, "example-protocol")
        self.assertEqual(scope.contracts[0].label, "Vault")
        self.assertEqual(scope.chain_ids, [1, 8453])

    def test_plain_scope(self):
        scope = parse_scope_file(EXAMPLES / "scope.txt")
        self.assertTrue(scope.is_domain_in_scope("app.example.com"))
        self.assertIn(8453, scope.chain_ids)

    def test_yaml_inline_and_nested(self):
        scope = parse_scope_text(
            "name: x\ndomains: [a.com, b.com]\nchain_ids:\n  - 1\n  - 137\n",
            filename="s.yaml")
        self.assertEqual(scope.domains, ["a.com", "b.com"])
        self.assertEqual(scope.chain_ids, [1, 137])

    def test_empty_scope_rejected(self):
        with self.assertRaises(ValueError):
            parse_scope_text("   ")

    def test_bad_plain_line_rejected(self):
        with self.assertRaises(ValueError):
            parse_scope_text("what is this line")


class ScopeEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.scope = parse_scope_file(EXAMPLES / "scope.json")

    def test_exact_and_subdomain_allowed(self):
        self.assertTrue(self.scope.is_domain_in_scope("example.com"))
        self.assertTrue(self.scope.is_domain_in_scope("app.example.com"))
        self.assertTrue(self.scope.is_domain_in_scope("https://api.example.com/v1"))

    def test_lookalike_domain_rejected(self):
        self.assertFalse(self.scope.is_domain_in_scope("example.com.evil.com"))
        self.assertFalse(self.scope.is_domain_in_scope("notexample.com"))
        self.assertFalse(self.scope.is_domain_in_scope("other.com"))

    def test_exclusion_overrides_allow(self):
        self.assertFalse(self.scope.is_domain_in_scope("status.example.com"))
        self.assertFalse(self.scope.is_domain_in_scope("deep.status.example.com"))

    def test_contract_and_chain(self):
        addr = "0x1111111111111111111111111111111111111111"
        self.assertTrue(self.scope.is_contract_in_scope(addr.upper().replace("0X", "0x"), 1))
        self.assertFalse(self.scope.is_contract_in_scope(addr, 137))
        self.assertFalse(self.scope.is_contract_in_scope(
            "0x9999999999999999999999999999999999999999", 1))
        self.assertTrue(self.scope.is_chain_in_scope(8453))
        self.assertFalse(self.scope.is_chain_in_scope(137))

    def test_require_raises(self):
        with self.assertRaises(ScopeViolation):
            self.scope.require_domain("evil.com")
        with self.assertRaises(ScopeViolation):
            self.scope.require_chain(999)
        with self.assertRaises(ScopeViolation):
            self.scope.require_contract(
                "0x9999999999999999999999999999999999999999", 1)


if __name__ == "__main__":
    unittest.main()
