import tempfile
import unittest
from pathlib import Path

from sentinel.agents import EngagementContext, MapperAgent, Web3HunterAgent
from sentinel.dedupe import known_issue_match
from sentinel.models import Finding
from sentinel.scope import Scope
from sentinel.source_analysis import (SourceFile, analyze_source_files,
                                      collect_source_files,
                                      map_source_surface)
from sentinel.tig import TIG


class SourceAnalysisTests(unittest.TestCase):
    def test_collect_skips_vendor_and_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "node.cpp").write_text("int main() { return 0; }\n")
            (root / "src" / "main.go").write_text("package main\n")
            (root / "vendor").mkdir()
            (root / "vendor" / "x.cpp").write_text("strcpy(a, b);\n")
            (root / "tests").mkdir()
            (root / "tests" / "t.cpp").write_text("strcpy(a, b);\n")
            files = collect_source_files(root)
            self.assertEqual({f.language for f in files}, {"cpp", "go"})
            self.assertEqual(map_source_surface(files)["source_files"], 2)
            self.assertEqual(len(collect_source_files(
                root, include_tests=True)), 3)

    def test_detectors_across_languages_stay_below_gate(self):
        files = [
            SourceFile("node.cpp", "cpp", "void f(char* d, char* s) { strcpy(d, s); }\n"),
            SourceFile("api.go", "go",
                       "cfg := &tls.Config{InsecureSkipVerify: true}\n"),
            SourceFile("app.ts", "typescript",
                       "const q = { $regex: userInput };\n"),
            SourceFile("safe.go", "go", "package main\n"),
        ]
        findings = analyze_source_files(files)
        detectors = {f.detector for f in findings}
        self.assertIn("source_cpp_unbounded_copy", detectors)
        self.assertIn("source_tls_verification_disabled", detectors)
        self.assertIn("source_mongo_regex_user_input", detectors)
        self.assertTrue(all(f.confidence < 0.7 for f in findings))
        self.assertTrue(all(not f.poc_evidence for f in findings))

    def test_hunter_and_mapper_use_source_files(self):
        files = [SourceFile("node.cpp", "cpp",
                            "void f(char* d, char* s) { strcpy(d, s); }\n")]
        scope = Scope(name="fractal", domains=["fractalbitcoin.io"])
        with TIG(":memory:") as tig:
            ctx = EngagementContext(scope=scope, tig=tig,
                                    inputs={"source_files": files})
            surface = MapperAgent().run(ctx)["surface_map"]
            self.assertEqual(surface["source"]["languages"], {"cpp": 1})
            result = Web3HunterAgent().run(ctx)
            self.assertEqual(len(result["finding_ids"]), 1)
            finding = tig.list_findings()[0]
            self.assertEqual(finding.detector, "source_cpp_unbounded_copy")

    def test_known_issue_exclusion(self):
        candidate = Finding(
            title="MongoDB regex built from a variable in search",
            severity="medium", cwe="CWE-1333", component="api.ts:1",
            root_cause="database regex built from variable user search input",
            vuln_class="regex_dos")
        match = known_issue_match(
            candidate,
            ["InSwap MongoDB $regex built from unescaped user search strings"])
        self.assertIsNotNone(match)
        self.assertIsNone(known_issue_match(
            candidate, ["Cadence Mining rotation timestamp issue"]))


if __name__ == "__main__":
    unittest.main()
