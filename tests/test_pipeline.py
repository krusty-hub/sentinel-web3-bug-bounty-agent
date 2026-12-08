import json
import tempfile
import unittest
from pathlib import Path

from sentinel.cli import main
from sentinel.dedupe import find_duplicates, similarity
from sentinel.hypotheses import seed_hypotheses
from sentinel.models import Finding
from sentinel.orchestrator import Orchestrator, Phase, PhaseError
from sentinel.recon import passive_recon
from sentinel.reporter import generate_report
from sentinel.scope import parse_scope_text
from sentinel.tig import TIG
from sentinel.validator import validate


def make_finding(**overrides):
    base = dict(
        title="Unprotected initializer in Vault",
        severity="high", cwe="CWE-862", component="Vault.sol:initialize",
        root_cause="initialize is externally callable with no guard so the "
                   "first caller sets the owner",
        description="Anyone can initialize the vault.",
        impact="Full privileged control and fund loss.",
        remediation="Add the initializer modifier.",
        confidence=0.9, evidence="function initialize(address)",
        poc_evidence="Local fork test output attached.",
        poc_steps=["Deploy sample", "Call initialize as attacker",
                   "Confirm owner changed"],
        detector="unprotected-initializer",
    )
    base.update(overrides)
    return Finding(**base)


class TigTests(unittest.TestCase):
    def test_nodes_edges_findings_audit(self):
        with TIG() as tig:
            target = tig.add_node("target", "demo", {"protocol_type": "lending"})
            domain = tig.add_node("domain", "app.example.com")
            tig.add_edge(target, domain, "has_domain")
            self.assertEqual(tig.neighbors(target)[0]["key"], "app.example.com")
            # Upsert does not duplicate.
            self.assertEqual(tig.add_node("domain", "app.example.com"), domain)

            finding = make_finding()
            fid = tig.add_finding(finding)
            loaded = tig.get_finding(fid)
            self.assertEqual(loaded.title, finding.title)
            self.assertEqual(loaded.poc_steps, finding.poc_steps)
            tig.set_finding_status(fid, "parked")
            self.assertEqual(len(tig.list_findings(status="parked")), 1)

            tig.audit("test", "did_thing", "detail")
            exported = tig.export()
            self.assertEqual(len(exported["nodes"]), 2)
            self.assertEqual(exported["audit_log"][0]["action"], "did_thing")


class OrchestratorTests(unittest.TestCase):
    def test_phase_order_enforced(self):
        scope = parse_scope_text('{"name": "x", "domains": ["example.com"]}')
        with TIG() as tig:
            orch = Orchestrator(scope, tig)
            self.assertEqual(orch.phase, Phase.RECON)
            with self.assertRaises(PhaseError):
                orch.advance(Phase.HUNTING)
            orch.advance()
            self.assertEqual(orch.phase, Phase.MAPPING)
            for _ in range(4):
                orch.advance()
            self.assertEqual(orch.phase, Phase.DONE)
            with self.assertRaises(PhaseError):
                orch.advance()


class ReconTests(unittest.TestCase):
    def test_local_inputs_filtered_by_scope(self):
        scope = parse_scope_text(
            '{"name": "x", "domains": ["example.com"],'
            ' "excluded_domains": ["status.example.com"]}')
        with TIG() as tig:
            summary = passive_recon(scope, tig, local_subdomains=[
                "app.example.com", "status.example.com", "evil.other.com"])
            self.assertEqual(summary["domains"], ["app.example.com"])
            self.assertFalse(summary["crtsh_enabled"])

    def test_crtsh_only_when_enabled_with_fake_fetcher(self):
        scope = parse_scope_text('{"name": "x", "domains": ["example.com"]}')
        payload = json.dumps([
            {"name_value": "api.example.com\n*.example.com"},
            {"name_value": "unrelated.other.com"},
        ]).encode()
        with TIG() as tig:
            summary = passive_recon(scope, tig, enable_crtsh=True,
                                    fetcher=lambda url: payload)
            self.assertIn("api.example.com", summary["domains"])
            self.assertNotIn("unrelated.other.com", summary["domains"])


class HypothesisTests(unittest.TestCase):
    def test_ranked_by_score(self):
        hyps = seed_hypotheses("lending")
        scores = [h.score for h in hyps]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertTrue(all(h.protocol_type == "lending" for h in hyps))

    def test_unknown_type_falls_back_to_generic(self):
        hyps = seed_hypotheses("something-new")
        self.assertTrue(hyps)
        self.assertEqual(hyps[0].protocol_type, "generic")


class ValidatorTests(unittest.TestCase):
    def test_no_poc_no_report(self):
        decision = validate(make_finding(poc_evidence=""))
        self.assertEqual(decision.status, "parked")
        self.assertFalse(decision.reportable)

    def test_low_confidence_human_review(self):
        self.assertEqual(validate(make_finding(confidence=0.5)).status,
                         "human_review")

    def test_critical_human_review(self):
        self.assertEqual(validate(make_finding(severity="critical")).status,
                         "human_review")

    def test_ready(self):
        self.assertTrue(validate(make_finding()).reportable)


class DedupeTests(unittest.TestCase):
    def test_similar_root_cause_detected(self):
        with TIG() as tig:
            tig.add_finding(make_finding())
            dupe = make_finding(
                title="Initializer missing guard",
                root_cause="initialize is externally callable without a "
                           "guard, first caller sets owner")
            matches = find_duplicates(dupe, tig)
            self.assertEqual(len(matches), 1)
            self.assertGreater(matches[0][1], 0.65)

    def test_unrelated_not_duplicate(self):
        a = make_finding()
        b = make_finding(
            title="Stored XSS in profile", cwe="CWE-79",
            component="web:profile",
            root_cause="profile bio rendered without escaping in admin panel")
        self.assertLess(similarity(a, b), 0.65)


class ReporterTests(unittest.TestCase):
    def test_complete_report_all_platforms(self):
        for platform in ("generic", "immunefi", "hackenproof", "hackerone"):
            report = generate_report(make_finding(), platform=platform)
            for needle in ("Severity", "CWE-862", "Vault.sol:initialize",
                           "Root cause", "Impact", "Proof of Concept"
                           if platform != "hackerone" else "Steps To Reproduce",
                           "initializer modifier"):
                self.assertIn(needle, report)

    def test_unvalidated_report_refused(self):
        with self.assertRaises(ValueError):
            generate_report(make_finding(poc_evidence=""))

    def test_draft_banner(self):
        report = generate_report(make_finding(poc_evidence=""), allow_draft=True)
        self.assertIn("DRAFT", report)


class CliTests(unittest.TestCase):
    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "demo"
            self.assertEqual(main(["demo", str(out)]), 0)
            analysis = json.loads((out / "analysis.json").read_text())
            self.assertGreaterEqual(len(analysis["findings"]), 3)
            # Out-of-scope subdomain was filtered during recon.
            self.assertNotIn("evil.other.com", analysis["recon"]["domains"])
            self.assertTrue((out / "report.md").exists())
            report = (out / "report.md").read_text()
            self.assertIn("Proof of Concept", report)

    def test_init_and_scope_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["init", tmp]), 0)
            scope = str(Path(tmp) / "scope.json")
            self.assertEqual(main(["scope-check", "--scope", scope,
                                   "--domain", "app.example.com"]), 0)
            self.assertEqual(main(["scope-check", "--scope", scope,
                                   "--domain", "evil.com"]), 2)

    def test_analyze_and_report_gate(self):
        examples = Path(__file__).parent.parent / "examples"
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "t.db")
            self.assertEqual(main([
                "analyze", "--scope", str(examples / "scope.json"),
                "--db", db,
                "--solidity", str(examples / "contracts/VulnerableVault.sol"),
                "--bundle", str(examples / "bundle.js"),
                "--abi", str(examples / "abi.json"),
            ]), 0)
            # No PoC evidence yet: report must be refused.
            self.assertEqual(main(["report", "--db", db, "--finding-id", "1"]), 2)
            poc = Path(tmp) / "poc.md"
            poc.write_text("Local sample reproduction output.")
            out = Path(tmp) / "report.md"
            self.assertEqual(main([
                "report", "--db", db, "--finding-id", "2",
                "--poc-file", str(poc), "--platform", "hackenproof",
                "--out", str(out), "--draft",
            ]), 0)
            self.assertIn("CWE", out.read_text())


if __name__ == "__main__":
    unittest.main()
