import tempfile
import unittest
from pathlib import Path

from sentinel.agents import EngagementContext, MapperAgent, Web3HunterAgent
from sentinel.dedupe import known_issue_match, similarity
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

    def test_node_indexer_detectors_and_false_positive_guards(self):
        files = [
            SourceFile("main.go", "go", 'import _ "net/http/pprof"\n'),
            SourceFile("api.go", "go", "b, _ := io.ReadAll(r.Body)\n"),
            SourceFile("pay.go", "go", "amt, _ := transferReward(user)\n"),
            SourceFile("err.go", "go",
                       'return fmt.Errorf("delete keys failed: %w", err)\n'),
            SourceFile("node.cpp", "cpp",
                       "auto n = static_cast<uint32_t>(amount);\n"),
        ]
        detectors = {f.detector for f in analyze_source_files(files)}
        self.assertIn("source_go_pprof_import", detectors)
        self.assertIn("source_unbounded_request_read", detectors)
        self.assertIn("source_ignored_error_value_path", detectors)
        self.assertIn("source_cpp_narrowing_cast_value", detectors)
        self.assertNotIn("source_sql_string_construction", detectors)

    def test_collect_skips_test_files_and_vendored_crypto(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "api_test.go").write_text("package api\n")
            (root / "secp256k1").mkdir()
            (root / "secp256k1" / "bench.c").write_text("strcpy(a,b);\n")
            (root / "main.go").write_text("package main\n")
            files = collect_source_files(root)
            self.assertEqual([f.path.endswith("main.go") for f in files],
                             [True])

    def test_distinct_locations_are_not_duplicates(self):
        a = Finding(title="SQL query built by string construction in a.go",
                    severity="high", cwe="CWE-89", component="a.go:1",
                    root_cause="SQL text is assembled with interpolated values",
                    evidence="a.go:1: q := fmt.Sprintf(...)")
        b = Finding(title="SQL query built by string construction in b.go",
                    severity="high", cwe="CWE-89", component="b.go:9",
                    root_cause="SQL text is assembled with interpolated values",
                    evidence="b.go:9: q := fmt.Sprintf(...)")
        self.assertLess(similarity(a, b), 0.65)

    def test_comments_ignored_and_context_confidence(self):
        files = [
            SourceFile("a.go", "go",
                       "// q := fmt.Sprintf(`SELECT * FROM %s`, table)\n"),
            SourceFile("b.go", "go",
                       "q := fmt.Sprintf(`SELECT * FROM t WHERE name = '%s'`, req.Query)\n"),
            SourceFile("c.go", "go",
                       "q := fmt.Sprintf(`SELECT * FROM %s`, table)\n"),
        ]
        findings = analyze_source_files(files)
        self.assertEqual(len(findings), 2)
        by_file = {f.component.split(":")[0]: f.confidence for f in findings}
        self.assertGreater(by_file["b.go"], by_file["c.go"])


if __name__ == "__main__":
    unittest.main()
