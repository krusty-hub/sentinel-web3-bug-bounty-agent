"""The eight SENTINEL agents.

Agents never call each other. Each reads inputs and prior state from the
Target Intelligence Graph (TIG) and writes results back to the TIG. The
Orchestrator is the only component that sequences them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .dedupe import find_duplicates, known_issue_match
from .hypotheses import seed_hypotheses
from .models import Finding
from .scope import Scope
from .secrets import classify_bundle
from .solidity import analyze_solidity
from .tig import TIG
from .validator import validate


@dataclass
class EngagementContext:
    scope: Scope
    tig: TIG
    inputs: dict[str, Any] = field(default_factory=dict)
    config: dict[str, Any] = field(default_factory=dict)
    http: Any = None  # sentinel.http_client.HttpClient or compatible

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        self.tig.audit(actor, action, detail)


def _finding_from_dict(data: dict[str, Any]) -> Finding:
    allowed = set(Finding.__dataclass_fields__)  # type: ignore[attr-defined]
    clean = {k: v for k, v in data.items() if k in allowed and k != "id"}
    clean.setdefault("cwe", "CWE-693")
    clean.setdefault("component", "unknown")
    clean.setdefault("root_cause", clean.get("title", "unspecified"))
    return Finding(**clean)


def _store_findings(ctx: EngagementContext, actor: str,
                    findings: list[Finding]) -> list[int]:
    ids: list[int] = []
    existing = ctx.tig.list_findings()
    for finding in findings:
        known = known_issue_match(finding, ctx.scope.known_issues)
        if known:
            finding.status = "duplicate"
            finding.metadata["known_issue_match"] = known[0]
            finding.metadata["known_issue_score"] = known[1]
        dupes = find_duplicates(finding, ctx.tig)
        if dupes:
            finding.status = "duplicate"
            finding.metadata["duplicate_of"] = [d[0].id for d in dupes]
            finding.metadata["duplicate_scores"] = [d[1] for d in dupes]
        fid = ctx.tig.add_finding(finding)
        node = ctx.tig.add_node("finding", str(fid),
                                {"title": finding.title, "severity": finding.severity,
                                 "detector": finding.detector})
        target = ctx.tig.add_node("target", ctx.scope.name, {})
        ctx.tig.add_edge(target, node, "has_finding")
        ids.append(fid)
        existing.append(finding)
    ctx.audit(actor, "findings_stored", f"{len(ids)} findings")
    return ids


class ReconAgent:
    name = "recon"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        sheet: dict[str, Any]
        try:
            from .intel import build_intelligence_sheet
            clients = ctx.inputs.get("recon_clients") or {}
            result = build_intelligence_sheet(
                ctx.scope, clients=clients,
                local_inputs=ctx.inputs.get("local_inputs") or {})
            sheet = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        except Exception as exc:  # recon sources must never kill the engagement
            sheet = {"name": ctx.scope.name, "domains": ctx.scope.domains,
                     "contracts": [c.address for c in ctx.scope.contracts],
                     "sources": {"intel": f"error: {exc}"}}
        hypotheses = [h.to_dict() for h in seed_hypotheses(ctx.scope.protocol_type)]
        sheet.setdefault("attack_hypotheses", hypotheses)
        ctx.tig.kv_set("intelligence_sheet", sheet)
        ctx.tig.add_node("target", ctx.scope.name,
                         {"protocol_type": ctx.scope.protocol_type,
                          "domains": ctx.scope.domains})
        for domain in ctx.scope.domains:
            node = ctx.tig.add_node("domain", domain, {})
            target = ctx.tig.add_node("target", ctx.scope.name, {})
            ctx.tig.add_edge(target, node, "has_domain")
        for contract in ctx.scope.contracts:
            node = ctx.tig.add_node("contract", contract.address,
                                    {"chain_id": contract.chain_id,
                                     "label": contract.label})
            target = ctx.tig.add_node("target", ctx.scope.name, {})
            ctx.tig.add_edge(target, node, "has_contract")
        ctx.audit(self.name, "intelligence_sheet_written",
                  f"{len(hypotheses)} hypotheses seeded")
        return {"intelligence_sheet": sheet, "hypotheses": hypotheses}


class MapperAgent:
    name = "mapper"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        surface: dict[str, Any] = {"endpoints": [], "functions": [], "routes": [],
                                   "roles": [], "websockets": [], "third_party": {}}
        try:
            from . import mapper as mapper_mod
            js_texts = []
            for js in ctx.inputs.get("js_bundles") or []:
                text = js["text"] if isinstance(js, dict) else str(js)
                js_texts.append(text)
                extracted = mapper_mod.extract_js_surface(text)
                surface["routes"].extend(extracted.get("routes") or [])
                surface["routes"].extend(extracted.get("api_paths") or [])
                surface["roles"].extend(extracted.get("roles") or [])
                surface["websockets"].extend(extracted.get("websockets") or [])
                for key, values in (extracted.get("third_party") or {}).items():
                    surface["third_party"].setdefault(key, []).extend(values)
                surface.setdefault("env_vars", []).extend(
                    extracted.get("env_vars") or [])
                surface.setdefault("params", []).extend(
                    extracted.get("params") or [])
                surface.setdefault("param_routes", []).extend(
                    extracted.get("param_routes") or [])
                from .xss import extract_dom_xss_surface
                label = js.get("name", "bundle") if isinstance(js, dict) else "bundle"
                for hit in extracted.get("secret_hits") or []:
                    surface.setdefault("secret_hits", []).append(
                        {**hit, "label": label, "source": "local_bundle"})
                dom = extract_dom_xss_surface(text, label)
                surface.setdefault("dom_xss", {"sinks": [], "sources": []})
                surface["dom_xss"]["sinks"].extend(dom["sinks"])
                surface["dom_xss"]["sources"].extend(dom["sources"])
            if ctx.inputs.get("openapi"):
                surface["endpoints"].extend(
                    mapper_mod.parse_openapi(ctx.inputs["openapi"]))
            if js_texts:
                surface["auth_flows"] = mapper_mod.extract_auth_flows(js_texts)
            for domain in ctx.scope.domains:
                if "." in domain and not domain.replace(".", "").isdigit():
                    surface.setdefault("subdomain_permutations", []).extend(
                        mapper_mod.subdomain_permutations(domain.lstrip("*."))[:50])
            for name, source in (ctx.inputs.get("solidity") or {}).items():
                mapped = mapper_mod.map_solidity_surface(source)
                surface.setdefault("contracts", []).append(
                    {"name": name, **mapped})
            if ctx.inputs.get("source_files"):
                from .source_analysis import map_source_surface
                surface["source"] = map_source_surface(
                    ctx.inputs["source_files"])
            if ctx.inputs.get("abi"):
                abi_map = mapper_mod.map_abi(ctx.inputs["abi"])
                surface["abi"] = abi_map
                surface["functions"].extend(abi_map.get("functions") or [])
            if ctx.inputs.get("web_urls") and ctx.http is not None:
                self._fetch_web_pages(ctx, surface, mapper_mod)
            if ctx.inputs.get("graphql_url") and ctx.http is not None \
                    and ctx.inputs.get("authorized_active"):
                client = mapper_mod.GraphQLClient(
                    ctx.http, ctx.inputs["graphql_url"], ctx.scope)
                surface["graphql"] = client.introspect()
        except Exception as exc:
            surface["error"] = str(exc)
        ctx.tig.kv_set("surface_map", surface)
        for endpoint in surface.get("endpoints", []):
            key = f"{endpoint.get('method', 'GET')} {endpoint.get('path', '')}"
            node = ctx.tig.add_node("endpoint", key, endpoint)
            target = ctx.tig.add_node("target", ctx.scope.name, {})
            ctx.tig.add_edge(target, node, "has_endpoint")
        ctx.audit(self.name, "surface_map_written",
                  f"{len(surface.get('endpoints', []))} endpoints, "
                  f"{len(surface.get('routes', []))} routes")
        return {"surface_map": surface}

    def _fetch_web_pages(self, ctx: EngagementContext,
                         surface: dict[str, Any], mapper_mod: Any) -> None:
        """Fetch in-scope pages, scripts, and linked source maps."""
        from urllib.parse import urlparse
        from .xss import extract_dom_xss_surface, extract_html_surface
        surface.setdefault("web_pages", [])
        surface.setdefault("xss_candidates", [])
        surface.setdefault("dom_xss", {"sinks": [], "sources": []})
        surface.setdefault("excluded_web_urls", [])
        surface.setdefault("web_request_count", 0)
        surface.setdefault("secret_hits", [])
        surface.setdefault("env_vars", [])
        surface.setdefault("source_maps", [])
        surface.setdefault("web_bundles", [])
        stopped: set[str] = set()
        for url in ctx.inputs.get("web_urls") or []:
            if not ctx.scope.is_url_in_scope(url):
                surface["excluded_web_urls"].append(
                    {"url": url, "reason": "out of scope"})
                ctx.audit(self.name, "web_url_excluded", url)
                continue
            host = urlparse(url).hostname or ""
            if host in stopped:
                surface["web_pages"].append(
                    {"url": url, "skipped": "host stopped after 429 or WAF"})
                continue
            try:
                surface["web_request_count"] += 1
                response = ctx.http.request("GET", url, {})
            except Exception as exc:
                stopped.add(host)
                surface["web_pages"].append(
                    {"url": url, "error": f"{type(exc).__name__}: {exc}",
                     "coverage": "incomplete, host stopped"})
                continue
            body = response.text[:2_000_000]
            page = {"url": url, "final_url": getattr(response, "url", url),
                    "status": int(response.status),
                    "content_type": (response.headers or {}).get(
                        "Content-Type", "")}
            if response.status == 429:
                stopped.add(host)
            extracted = extract_html_surface(body, url)
            page.update({k: extracted[k] for k in
                         ("scripts", "links", "forms", "xss_candidates")})
            for candidate in extracted["xss_candidates"]:
                if ctx.scope.is_url_in_scope(candidate["url"]):
                    surface["xss_candidates"].append(candidate)
                else:
                    surface["excluded_web_urls"].append(
                        {"url": candidate["url"],
                         "reason": "candidate out of scope"})
            surface["dom_xss"]["sinks"].extend(extracted["dom_xss"]["sinks"])
            surface["dom_xss"]["sources"].extend(
                extracted["dom_xss"]["sources"])
            for link in extracted["links"]:
                if ctx.scope.is_url_in_scope(link):
                    from urllib.parse import urlparse as _parse_link
                    path = _parse_link(link).path
                    if path and path != "/":
                        surface["routes"].append(path)
            page_surface = mapper_mod.extract_js_surface(body)
            surface.setdefault("params", []).extend(
                page_surface.get("params") or [])
            from urllib.parse import urlparse as _parse_origin
            _origin = "{0.scheme}://{0.netloc}".format(_parse_origin(url))
            surface.setdefault("param_routes", []).extend(
                {**pair, "origin": _origin}
                for pair in page_surface.get("param_routes") or [])
            surface["env_vars"].extend(page_surface.get("env_vars") or [])
            for hit in page_surface.get("secret_hits") or []:
                surface["secret_hits"].append(
                    {**hit, "label": url, "source": "web_page"})
            fetched_scripts = []
            def _script_priority(script_url: str) -> int:
                name = script_url.rsplit("/", 1)[-1].lower()
                if "config" in name:
                    return 0
                if name.startswith(("main", "app", "index")):
                    return 1
                if "polyfill" in name or "runtime" in name:
                    return 3
                return 2
            for script_url in sorted(extracted["scripts"],
                                     key=_script_priority)[:8]:
                if not ctx.scope.is_url_in_scope(script_url):
                    surface["excluded_web_urls"].append(
                        {"url": script_url, "reason": "script out of scope"})
                    continue
                if (urlparse(script_url).hostname or "") in stopped:
                    continue
                try:
                    surface["web_request_count"] += 1
                    script_resp = ctx.http.request("GET", script_url, {})
                except Exception as exc:
                    stopped.add(urlparse(script_url).hostname or "")
                    fetched_scripts.append(
                        {"url": script_url,
                         "error": f"{type(exc).__name__}: {exc}",
                         "coverage": "incomplete, host stopped"})
                    continue
                if script_resp.status == 429:
                    stopped.add(urlparse(script_url).hostname or "")
                text = script_resp.text[:2_000_000]
                js_surface = mapper_mod.extract_js_surface(text)
                surface["routes"].extend(js_surface.get("routes") or [])
                surface["routes"].extend(js_surface.get("api_paths") or [])
                surface.setdefault("params", []).extend(
                    js_surface.get("params") or [])
                from urllib.parse import urlparse as _parse_script_origin
                _script_origin = "{0.scheme}://{0.netloc}".format(
                    _parse_script_origin(script_url))
                surface.setdefault("param_routes", []).extend(
                    {**pair, "origin": _script_origin}
                    for pair in js_surface.get("param_routes") or [])
                surface["env_vars"].extend(js_surface.get("env_vars") or [])
                surface["roles"].extend(js_surface.get("roles") or [])
                surface["websockets"].extend(
                    js_surface.get("websockets") or [])
                for hit in js_surface.get("secret_hits") or []:
                    surface["secret_hits"].append(
                        {**hit, "label": script_url, "source": "web_bundle"})
                surface["web_bundles"].append({
                    "url": script_url, "status": int(script_resp.status),
                    "routes": js_surface.get("routes") or [],
                    "api_paths": js_surface.get("api_paths") or [],
                    "params": js_surface.get("params") or [],
                    "env_vars": js_surface.get("env_vars") or [],
                    "secret_hits": js_surface.get("secret_hits") or [],
                })
                self._fetch_source_map(ctx, surface, mapper_mod,
                                       script_url, text, stopped)
                dom = extract_dom_xss_surface(text, script_url)
                surface["dom_xss"]["sinks"].extend(dom["sinks"])
                surface["dom_xss"]["sources"].extend(dom["sources"])
                fetched_scripts.append(
                    {"url": script_url, "status": int(script_resp.status),
                     "bytes": len(script_resp.body or b""),
                     "params": js_surface.get("params") or [],
                     "dom_sinks": len(dom["sinks"])})
            page["fetched_scripts"] = fetched_scripts
            surface["web_pages"].append(page)
        # Dedupe candidates and params while preserving order.
        seen = set(); deduped = []
        for cand in surface["xss_candidates"]:
            key = (cand["url"], cand["param"])
            if key not in seen:
                seen.add(key); deduped.append(cand)
        surface["xss_candidates"] = deduped
        excluded_seen = set(); excluded = []
        for item in surface["excluded_web_urls"]:
            key = (item["url"], item["reason"])
            if key not in excluded_seen:
                excluded_seen.add(key); excluded.append(item)
        surface["excluded_web_urls"] = excluded
        surface["params"] = sorted(set(surface.get("params") or []))
        surface["routes"] = sorted(set(surface.get("routes") or []))
        surface["roles"] = sorted(set(surface.get("roles") or []))
        surface["websockets"] = sorted(set(surface.get("websockets") or []))
        env_seen = set(); env_vars = []
        for item in surface.get("env_vars") or []:
            key = (item.get("name"), item.get("classification"))
            if key not in env_seen:
                env_seen.add(key); env_vars.append(item)
        surface["env_vars"] = env_vars
        hit_seen = set(); hits = []
        for item in surface.get("secret_hits") or []:
            key = (item.get("label"), item.get("kind"), item.get("line"),
                   item.get("redacted"))
            if key not in hit_seen:
                hit_seen.add(key); hits.append(item)
        surface["secret_hits"] = hits

    def _fetch_source_map(self, ctx: EngagementContext,
                          surface: dict[str, Any], mapper_mod: Any,
                          script_url: str, text: str,
                          stopped: set[str]) -> None:
        """Fetch a linked in-scope source map and inventory it redacted."""
        import re as _re
        from urllib.parse import urljoin, urlparse
        matches = _re.findall(r"sourceMappingURL=([^\s]+)", text)
        if not matches:
            return
        map_ref = matches[-1].strip().strip(chr(34) + chr(39))
        if map_ref.startswith("data:"):
            surface["source_maps"].append(
                {"script_url": script_url, "inline": True,
                 "note": "inline source map present, content not stored"})
            return
        map_url = urljoin(script_url, map_ref)
        if not ctx.scope.is_url_in_scope(map_url):
            surface["excluded_web_urls"].append(
                {"url": map_url, "reason": "source map out of scope"})
            return
        if (urlparse(map_url).hostname or "") in stopped:
            surface["source_maps"].append(
                {"url": map_url, "script_url": script_url,
                 "skipped": "host stopped"})
            return
        if any(item.get("url") == map_url
               for item in surface.get("source_maps") or []):
            return
        try:
            surface["web_request_count"] += 1
            response = ctx.http.request("GET", map_url, {})
        except Exception as exc:
            stopped.add(urlparse(map_url).hostname or "")
            surface["source_maps"].append(
                {"url": map_url, "script_url": script_url,
                 "error": f"{type(exc).__name__}: {exc}",
                 "coverage": "incomplete, host stopped"})
            return
        if response.status == 429:
            stopped.add(urlparse(map_url).hostname or "")
        record: dict[str, Any] = {
            "url": map_url, "script_url": script_url,
            "status": int(response.status),
            "bytes": len(response.body or b""),
            "sources": [], "sources_content_present": False,
            "secret_hits": [], "env_vars": [],
        }
        if response.status == 200:
            try:
                payload = json.loads(response.text[:5_000_000])
            except Exception:
                payload = {}
            if isinstance(payload, dict):
                sources = payload.get("sources") or []
                contents = payload.get("sourcesContent") or []
                record["sources"] = [str(x)[:300] for x in sources[:100]]
                record["sources_content_present"] = bool(
                    any(isinstance(x, str) and x for x in contents))
                for index, content in enumerate(contents[:100]):
                    if not isinstance(content, str):
                        continue
                    label = (str(sources[index]) if index < len(sources)
                             else f"source-{index}")
                    extracted = mapper_mod.extract_js_surface(content)
                    surface["routes"].extend(extracted.get("routes") or [])
                    surface["routes"].extend(extracted.get("api_paths") or [])
                    surface.setdefault("params", []).extend(
                        extracted.get("params") or [])
                    surface.setdefault("param_routes", []).extend(
                        extracted.get("param_routes") or [])
                    record["env_vars"].extend(extracted.get("env_vars") or [])
                    surface["env_vars"].extend(extracted.get("env_vars") or [])
                    for hit in extracted.get("secret_hits") or []:
                        item = {**hit, "label": f"{map_url}:{label}",
                                "source": "source_map"}
                        record["secret_hits"].append(item)
                        surface["secret_hits"].append(item)
        surface["source_maps"].append(record)


class Web2HunterAgent:
    name = "web2_hunter"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        findings: list[Finding] = []
        for bundle in ctx.inputs.get("js_bundles") or []:
            text = bundle["text"] if isinstance(bundle, dict) else str(bundle)
            label = bundle.get("name", "bundle") if isinstance(bundle, dict) else "bundle"
            for hit in classify_bundle(text):
                if hit.classification != "secret":
                    continue
                findings.append(Finding(
                    title=f"Secret material exposed in JS bundle ({hit.kind})",
                    severity="high", cwe="CWE-798", component=label,
                    root_cause=f"{hit.kind} shipped to the browser in {label}",
                    description="A credential classified as secret is present in "
                                "client-side code. It was not used.",
                    impact="Anyone can extract and abuse the credential.",
                    remediation="Move the credential server-side, rotate it, and "
                                "ship only publishable keys to the browser.",
                    confidence=hit.confidence,
                    evidence=f"{hit.kind} at line {hit.line}: {hit.redacted}",
                    detector="bundle_secret_classifier", vuln_class="secret_exposure"))
        surface = ctx.tig.kv_get("surface_map", {}) or {}
        for hit in surface.get("secret_hits") or []:
            if hit.get("classification") != "secret" or \
                    hit.get("source") == "local_bundle":
                continue
            label = str(hit.get("label") or "web bundle")
            findings.append(Finding(
                title=f"Secret material exposed in web content ({hit.get('kind')})",
                severity="high", cwe="CWE-798", component=label,
                root_cause=f"{hit.get('kind')} shipped to the browser in {label}",
                description="A credential classified as secret is present in "
                            "client-side content. It was not used or validated.",
                impact="Anyone can extract and abuse the credential.",
                remediation="Move the credential server-side, rotate it, and "
                            "ship only publishable keys to the browser.",
                confidence=float(hit.get("confidence") or 0.8),
                evidence=(f"{hit.get('kind')} at line {hit.get('line')}: "
                          f"{hit.get('redacted')}"),
                poc_evidence=json.dumps(hit, default=str)[:2000],
                poc_steps=["Fetch the captured in-scope page, bundle, or source map.",
                           "Locate the redacted secret classification at the captured line.",
                           "Do not use or validate the credential."],
                detector="bundle_secret_classifier",
                vuln_class="secret_exposure"))
        for source_map in surface.get("source_maps") or []:
            if source_map.get("status") == 200 and \
                    source_map.get("sources_content_present"):
                findings.append(Finding(
                    title="Public source map exposes original source content",
                    severity="low", cwe="CWE-200",
                    component=str(source_map.get("url")),
                    root_cause="A linked source map is publicly fetchable "
                               "and contains sourcesContent.",
                    description="Source exposure alone is not proof of a "
                                "vulnerability. Parked unless secret "
                                "material is also classified.",
                    impact="Attackers can read original client source and "
                           "hidden route names.",
                    remediation="Do not publish source maps with "
                                "sourcesContent in production.",
                    confidence=0.55,
                    evidence=json.dumps(
                        {k: source_map.get(k) for k in
                         ("url", "script_url", "status", "bytes", "sources")},
                        default=str)[:2000],
                    detector="source_map_exposure",
                    vuln_class="information_exposure"))
        for sink in (surface.get("dom_xss") or {}).get("sinks") or []:
            if sink.get("sanitizer_nearby"):
                continue
            findings.append(Finding(
                title=f"Potential DOM XSS sink ({sink.get('kind')})",
                severity="medium", cwe="CWE-79",
                component=f"{sink.get('label')}:{sink.get('line')}",
                root_cause="Attacker-controlled data may reach an HTML sink "
                           "without a nearby sanitizer.",
                description="Static DOM sink analysis only. No executable "
                            "proof was produced, so this stays parked.",
                impact="Possible script execution in a victim browser if "
                       "untrusted data reaches the sink.",
                remediation="Use textContent or sanitize with DOMPurify "
                            "before HTML insertion.",
                confidence=float(sink.get("confidence") or 0.45),
                evidence=json.dumps(sink, default=str)[:2000],
                detector="dom_xss_sink", vuln_class="xss"))
        active_results: list[dict[str, Any]] = []
        if ctx.inputs.get("authorized_active") and ctx.inputs.get("xss_checks") \
                and ctx.http is not None:
            active_results.extend(self._xss(ctx, findings, surface))
        if ctx.inputs.get("authorized_active") and ctx.inputs.get("sqli_checks") \
                and ctx.http is not None:
            active_results.extend(self._sqli(ctx, findings, surface))
        if ctx.inputs.get("authorized_active") and \
                (ctx.inputs.get("exposed_checks") or
                 ctx.inputs.get("admin_checks")) and ctx.http is not None:
            active_results.extend(self._sensitive_routes(ctx, findings, surface))
        if ctx.inputs.get("authorized_active") and ctx.inputs.get("base_url") \
                and ctx.http is not None:
            active_results.extend(self._active(ctx, findings))
        elif ctx.inputs.get("base_url"):
            ctx.audit(self.name, "active_tests_skipped",
                      "authorized_active flag not set")
        ids = _store_findings(ctx, self.name, findings)
        return {"finding_ids": ids, "active_results": active_results}


    def _sqli(self, ctx: EngagementContext, findings: list[Finding],
              surface: dict[str, Any]) -> list[dict[str, Any]]:
        from .web_checks import SqliDifferentialTester, sqli_candidates
        tester = SqliDifferentialTester(ctx.http, ctx.scope, authorized=True)
        results: list[dict[str, Any]] = []
        for candidate in sqli_candidates(surface):
            if not ctx.scope.is_url_in_scope(candidate["url"]):
                results.append({
                    "test": "sqli_differential", "endpoint": candidate["url"],
                    "verdict": "inconclusive",
                    "evidence": {"param": candidate["param"],
                                 "skipped": "candidate out of scope"},
                    "finding": None,
                    "candidate_source": candidate.get("source")})
                continue
            result = tester.test(candidate["url"], candidate["param"],
                                 authorized=True)
            result["candidate_source"] = candidate.get("source")
            results.append(result)
            if result.get("verdict") == "confirmed":
                _append_result_finding(findings, result, "sql_injection")
            elif result.get("verdict") == "inconclusive" and \
                    (result.get("evidence") or {}).get("probes"):
                findings.append(Finding(
                    title="SQL injection differential inconclusive in "
                          f"{candidate['param']} parameter",
                    severity="low", cwe="CWE-89",
                    component=candidate["url"],
                    root_cause="True/false responses differed without a "
                               "baseline match or SQL error proof.",
                    description="Parked by the validator gate. No data "
                                "was extracted.",
                    impact="Unproven.",
                    remediation="Use parameterized queries and verify the "
                                "endpoint manually with owned test data.",
                    confidence=0.4,
                    evidence=json.dumps(result.get("evidence"),
                                        default=str)[:2000],
                    detector="sqli_differential",
                    vuln_class="sql_injection"))
        ctx.audit(self.name, "sqli_checks_complete",
                  f"{len(results)} candidates, {tester.request_count} requests")
        return results

    def _sensitive_routes(self, ctx: EngagementContext,
                          findings: list[Finding],
                          surface: dict[str, Any]) -> list[dict[str, Any]]:
        from .web_checks import (SensitiveRouteChecker,
                                 sensitive_route_candidates)
        checker = SensitiveRouteChecker(ctx.http, ctx.scope, authorized=True)
        results: list[dict[str, Any]] = []
        for candidate in sensitive_route_candidates(surface):
            if not ctx.scope.is_url_in_scope(candidate["url"]):
                results.append({
                    "test": "sensitive_route_unauthenticated",
                    "endpoint": candidate["url"], "verdict": "inconclusive",
                    "evidence": {"source": candidate.get("source"),
                                 "skipped": "candidate out of scope"},
                    "finding": None})
                continue
            result = checker.test(candidate["url"], authorized=True,
                                  source=candidate.get("source", "discovered"))
            results.append(result)
            if result.get("verdict") == "confirmed":
                _append_result_finding(findings, result, "admin_exposure")
            elif result.get("verdict") == "inconclusive" and \
                    (result.get("evidence") or {}).get("status") == 200:
                findings.append(Finding(
                    title="Sensitive route returned 200 without proof: "
                          f"{candidate['url']}",
                    severity="low", cwe="CWE-862",
                    component=candidate["url"],
                    root_cause="Unauthenticated 200 response without a "
                               "sensitive marker or with SPA fallback "
                               "ambiguity.",
                    description="Parked by the validator gate. A 200 "
                                "alone is not an admin bypass.",
                    impact="Unproven.",
                    remediation="Confirm the route requires authentication "
                                "and server-side authorization.",
                    confidence=0.4,
                    evidence=json.dumps(result.get("evidence"),
                                        default=str)[:2000],
                    detector="sensitive_route_unauthenticated",
                    vuln_class="admin_exposure"))
        ctx.audit(self.name, "sensitive_route_checks_complete",
                  f"{len(results)} candidates, {checker.request_count} requests")
        return results

    def _xss(self, ctx: EngagementContext, findings: list[Finding],
             surface: dict[str, Any]) -> list[dict[str, Any]]:
        from .xss import ReflectedXssTester
        tester = ReflectedXssTester(ctx.http, ctx.scope, authorized=True)
        candidates = list(surface.get("xss_candidates") or [])
        # Discovered bundle params are tested on each fetched page, capped.
        page_urls = [p["url"] for p in surface.get("web_pages") or []
                     if p.get("status") and int(p["status"]) < 400]
        seen = {(c["url"], c["param"]) for c in candidates}
        common_params = ["q", "search", "query", "keyword", "term", "name"]
        for param in common_params:
            for url in page_urls:
                if (url, param) not in seen:
                    candidates.append({"url": url, "param": param,
                                       "source": "common_param"})
                    seen.add((url, param))
        for param in surface.get("params") or []:
            for url in page_urls:
                if (url, param) not in seen:
                    candidates.append({"url": url, "param": param,
                                       "source": "bundle_param"})
                    seen.add((url, param))
        results: list[dict[str, Any]] = []
        for candidate in candidates[:60]:
            if not ctx.scope.is_url_in_scope(candidate["url"]):
                results.append({
                    "test": "reflected_xss_marker",
                    "endpoint": candidate["url"], "verdict": "inconclusive",
                    "evidence": {"param": candidate["param"],
                                 "skipped": "candidate out of scope"},
                    "finding": None,
                    "candidate_source": candidate.get("source")})
                continue
            result = tester.test(candidate["url"], candidate["param"],
                                 authorized=True)
            result["candidate_source"] = candidate.get("source")
            results.append(result)
            if result.get("verdict") == "confirmed":
                _append_result_finding(findings, result, "xss")
            elif result.get("verdict") == "inconclusive" and \
                    (result.get("evidence") or {}).get(
                        "classification", {}).get("reflected"):
                findings.append(Finding(
                    title="Reflected marker without executable context in "
                          f"{candidate['param']} parameter",
                    severity="low", cwe="CWE-79",
                    component=candidate["url"],
                    root_cause="Input reflected, but SENTINEL did not prove "
                               "an executable context.",
                    description="Reflection alone is not a bug. Parked by "
                                "the validator gate.",
                    impact="Unproven.",
                    remediation="Keep context-aware output encoding.",
                    confidence=0.4,
                    evidence=json.dumps(result.get("evidence"), default=str)[:2000],
                    detector="reflected_xss_marker", vuln_class="xss"))
        ctx.audit(self.name, "xss_checks_complete",
                  f"{len(results)} candidates, {tester.request_count} requests")
        return results

    def _active(self, ctx: EngagementContext,
                findings: list[Finding]) -> list[dict[str, Any]]:
        from . import web2 as web2_mod
        results: list[dict[str, Any]] = []
        base = ctx.inputs["base_url"]
        raw_sessions = ctx.inputs.get("sessions") or {}
        sessions = {}
        for key, value in raw_sessions.items():
            if isinstance(value, web2_mod.Session):
                sessions[key] = value
            elif isinstance(value, dict):
                sessions[key] = web2_mod.Session(
                    name=value.get("name", key),
                    headers=value.get("headers") or {},
                    cookies=value.get("cookies") or {})
        endpoints = []
        for spec in ctx.inputs.get("endpoint_specs") or []:
            if isinstance(spec, web2_mod.EndpointSpec):
                endpoints.append(spec)
            elif isinstance(spec, dict):
                endpoints.append(web2_mod.EndpointSpec(
                    method=spec.get("method", "GET"),
                    path_template=spec.get("path_template") or spec.get("path", "/"),
                    kind=spec.get("kind", "bola"),
                    owner_marker=spec.get("owner_marker")))
        bola_specs = [e for e in endpoints if e.kind == "bola"]
        bfla_specs = [e for e in endpoints if e.kind == "bfla"]
        if bola_specs and "a" in sessions and "b" in sessions:
            tester = web2_mod.BolaTester(ctx.http, ctx.scope, sessions["a"],
                                         sessions["b"],
                                         ctx.inputs.get("resource_ids_a") or [])
            for result in tester.run(base, bola_specs, authorized=True):
                results.append(_result_dict(result))
                _append_result_finding(findings, result, "bola")
        if bfla_specs and ("b" in sessions or "low" in sessions):
            tester = web2_mod.BflaTester(ctx.http, ctx.scope,
                                         sessions.get("low") or sessions["b"])
            for result in tester.run(base, bfla_specs, authorized=True):
                results.append(_result_dict(result))
                _append_result_finding(findings, result, "bfla")
        cors = web2_mod.CorsTester(ctx.http, ctx.scope)
        for result in _as_list(cors.run(base, authorized=True)):
            results.append(_result_dict(result))
            _append_result_finding(findings, result, "cors")
        debug = web2_mod.DebugPathChecker(ctx.http, ctx.scope)
        for result in _as_list(debug.run(base, authorized=True)):
            results.append(_result_dict(result))
            _append_result_finding(findings, result, "debug_exposure")
        ctx.audit(self.name, "active_tests_complete", f"{len(results)} checks")
        return results


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _result_dict(result: Any) -> dict[str, Any]:
    if isinstance(result, dict):
        return result
    if hasattr(result, "__dict__"):
        return {k: v for k, v in vars(result).items() if k != "finding"}
    return {"result": str(result)}


def _append_result_finding(findings: list[Finding], result: Any,
                           vuln_class: str) -> None:
    verdict = result.get("verdict") if isinstance(result, dict) \
        else getattr(result, "verdict", None)
    if verdict != "confirmed":
        return
    data = result.get("finding") if isinstance(result, dict) \
        else getattr(result, "finding", None)
    evidence = result.get("evidence") if isinstance(result, dict) \
        else getattr(result, "evidence", {})
    if isinstance(data, Finding):
        finding = data
    elif isinstance(data, dict) and data:
        finding = _finding_from_dict(data)
    else:
        endpoint = result.get("endpoint", "endpoint") if isinstance(result, dict) \
            else getattr(result, "endpoint", "endpoint")
        finding = Finding(
            title=f"Confirmed {vuln_class} issue at {endpoint}",
            severity="high", cwe="CWE-862", component=str(endpoint),
            root_cause=f"Active {vuln_class} test confirmed against operator "
                       "owned accounts",
            confidence=0.9, detector=f"web2_{vuln_class}", vuln_class=vuln_class)
    finding.confidence = max(finding.confidence, 0.82)
    finding.poc_evidence = finding.poc_evidence or json.dumps(evidence, default=str)[:4000]
    finding.poc_steps = finding.poc_steps or [
        "Replay only the captured benign request sequence.",
        "Compare the response with the captured baseline evidence.",
        "Stop at proof. Do not access other-user data or extract data."]
    finding.vuln_class = finding.vuln_class or vuln_class
    findings.append(finding)


class Web3HunterAgent:
    name = "web3_hunter"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        findings: list[Finding] = []
        sources: dict[str, str] = ctx.inputs.get("solidity") or {}
        tool_status: dict[str, Any] = {}
        try:
            from .contract_analysis import analyze_contracts, rank_hypotheses
            findings.extend(analyze_contracts(sources))
            ranked = rank_hypotheses(findings, ctx.inputs.get("tvl_usd") or 0.0,
                                     ctx.inputs.get("bounty_cap_usd") or 0.0)
            ctx.tig.kv_set("ranked_hypotheses",
                           [{k: v for k, v in r.items() if k != "finding"}
                            for r in ranked])
        except Exception as exc:
            ctx.audit(self.name, "contract_analysis_error", str(exc))
            for name, source in sources.items():
                findings.extend(analyze_solidity(source, component=name))
        try:
            from .tool_adapters import doctor
            tool_status = {k: (v.to_dict() if hasattr(v, "to_dict") else v)
                           for k, v in doctor().items()}
            ctx.tig.kv_set("tool_status", tool_status)
        except Exception as exc:
            ctx.audit(self.name, "tool_doctor_error", str(exc))
        if ctx.inputs.get("source_files"):
            try:
                from .source_analysis import analyze_source_files
                source_findings = analyze_source_files(
                    ctx.inputs["source_files"])
                findings.extend(source_findings)
                ctx.audit(self.name, "source_analysis_complete",
                          f"{len(source_findings)} source hypotheses")
            except Exception as exc:
                ctx.audit(self.name, "source_analysis_error", str(exc))
        llm_result = self._llm_layer(ctx, sources)
        if llm_result.get("findings"):
            findings.extend(llm_result["findings"])
        ids = _store_findings(ctx, self.name, findings)
        return {"finding_ids": ids, "tool_status": tool_status,
                "llm": {k: v for k, v in llm_result.items() if k != "findings"}}

    def _llm_layer(self, ctx: EngagementContext,
                   sources: dict[str, str]) -> dict[str, Any]:
        if not ctx.config.get("llm_enabled"):
            return {"status": "disabled"}
        try:
            from .knowledge import knowledge_pack_text
            from .llm import (CostTracker, LLMClient, build_reasoning_prompt,
                              parse_llm_findings)
            client = LLMClient()
            sheet = ctx.tig.kv_get("intelligence_sheet", {})
            prompt = build_reasoning_prompt(
                sheet, {"contracts": list(sources),
                        "source_excerpt": "\n".join(sources.values())[:12000]},
                knowledge_pack_text(["owasp_sc_top10"]))
            if isinstance(prompt, dict):
                response = client.complete(prompt["system"], prompt["user"])
            else:
                response = client.complete(
                    "Reply with a JSON array of findings only.", str(prompt))
            if response.get("status") in ("unavailable", "error"):
                ctx.audit(self.name, "llm_unavailable", response.get("detail", ""))
                return response
            tracker = CostTracker()
            tracker.record("hunting", response.get("backend", ""),
                           response.get("input_tokens", 0),
                           response.get("output_tokens", 0),
                           response.get("cost_usd", 0.0))
            ctx.tig.record_cost("hunting", "llm", response.get("cost_usd", 0.0),
                                response.get("model", ""))
            return {"status": "ok", "cost_usd": response.get("cost_usd", 0.0),
                    "findings": parse_llm_findings(response.get("text", ""))}
        except Exception as exc:
            ctx.audit(self.name, "llm_error", str(exc))
            return {"status": "error", "detail": str(exc)}


class ValidatorAgent:
    name = "validator"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        decisions: dict[int, dict[str, Any]] = {}
        poc_map: dict[str, Any] = ctx.inputs.get("poc_results") or {}
        for finding in ctx.tig.list_findings():
            if finding.status == "duplicate":
                decisions[finding.id] = {"status": "discarded",
                                         "reasons": ["duplicate root cause"]}
                continue
            poc = poc_map.get(str(finding.id)) or poc_map.get(finding.detector)
            if poc is None and finding.poc_evidence.strip() and finding.poc_steps:
                poc = {"passed": True, "evidence": finding.poc_evidence,
                       "steps": finding.poc_steps,
                       "source": "captured_evidence"}
            if poc and poc.get("passed"):
                finding.poc_evidence = finding.poc_evidence or str(
                    poc.get("evidence", ""))
                finding.poc_steps = finding.poc_steps or list(
                    poc.get("steps", []))
                finding.confidence = max(finding.confidence, 0.85)
            try:
                from .validation import ValidationGate, map_severity
                gate = ValidationGate()
                decision = gate.validate_finding(
                    finding, poc_result=poc, duplicate=False)
                status = decision.get("decision") if isinstance(decision, dict) \
                    else getattr(decision, "decision", None) \
                    or getattr(decision, "status", "parked")
                reasons = decision.get("reasons", []) if isinstance(decision, dict) \
                    else getattr(decision, "reasons", [])
                platform = ctx.scope.platform or "immunefi"
                mapped = map_severity(
                    finding, platform if platform in
                    ("immunefi", "hackenproof", "hackerone", "sherlock")
                    else "immunefi",
                    ctx.inputs.get("tvl_usd"), finding.impact_usd)
                finding.platform_severity = (
                    mapped.get("mapped", "") if isinstance(mapped, dict)
                    else str(mapped))
                finding.metadata["severity_mapping"] = mapped
            except Exception:
                gate_decision = validate(finding)
                status = {"ready": "validated", "human_review": "human_review",
                          "parked": "parked"}[gate_decision.status]
                reasons = gate_decision.reasons
            finding.status = status
            ctx.tig.update_finding(finding)
            if status == "human_review" or finding.severity == "critical":
                ctx.tig.enqueue_review(finding.id, "; ".join(reasons) or status)
            decisions[finding.id] = {"status": status, "reasons": reasons}
        ctx.tig.kv_set("validation_decisions", {str(k): v for k, v in decisions.items()})
        ctx.audit(self.name, "validation_complete", f"{len(decisions)} findings")
        return {"decisions": decisions}


class ReporterAgent:
    name = "reporter"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        from .reporter import generate_report
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        platform = ctx.inputs.get("platform") or ctx.scope.platform or "generic"
        if platform not in ("generic", "immunefi", "hackenproof", "hackerone",
                            "sherlock"):
            platform = "generic"
        reports: dict[str, str] = {}
        for finding in ctx.tig.list_findings():
            if finding.status not in ("validated", "human_review", "ready"):
                continue
            report = generate_report(finding, platform=platform, allow_draft=True)
            try:
                from .submission import triager_simulation
                issues = triager_simulation(report, finding.to_dict(), platform)
                if issues:
                    ctx.audit(self.name, "triager_issues",
                              f"finding {finding.id}: {issues}")
            except Exception:
                pass
            reports[str(finding.id)] = report
            node = ctx.tig.add_node("report", str(finding.id),
                                    {"platform": platform})
            ctx.tig.add_edge(ctx.tig.add_node("finding", str(finding.id), {}),
                             node, "reported_as")
        ctx.tig.kv_set("reports", reports)
        ctx.audit(self.name, "reports_written", f"{len(reports)} reports")
        return {"reports": reports, "platform": platform}


class MemoryAgent:
    name = "memory"

    def run(self, ctx: EngagementContext) -> dict[str, Any]:
        ctx.audit(self.name, "phase_started", ctx.scope.name)
        result: dict[str, Any] = {"remembered": 0, "similar": [], "links": []}
        try:
            from .memory_store import MemoryStore
            path = ctx.config.get("memory_path") or ":memory:"
            store = MemoryStore(path)
            for finding in ctx.tig.list_findings():
                if finding.status == "duplicate":
                    continue
                store.remember_finding(finding.to_dict(), ctx.scope.protocol_type,
                                       outcome=finding.status)
                result["remembered"] += 1
                similar = store.search_similar(
                    f"{finding.title} {finding.root_cause}", k=3)
                for hit in similar:
                    if hit.get("score", 0) > 0.5 and \
                            hit.get("title") != finding.title:
                        result["links"].append(
                            {"finding_id": finding.id, "similar": hit})
            store.record_fingerprint(ctx.scope.protocol_type,
                                     {"name": ctx.scope.name,
                                      "domains": ctx.scope.domains})
            result["yield"] = store.bounty_yield()
            ctx.tig.kv_set("memory_links", result["links"])
        except Exception as exc:
            result["error"] = str(exc)
            ctx.audit(self.name, "memory_error", str(exc))
        ctx.audit(self.name, "memory_complete",
                  f"{result['remembered']} findings remembered")
        return result


AGENTS = {
    "orchestrator": None,  # the Orchestrator itself, see orchestrator.py
    "recon": ReconAgent,
    "mapper": MapperAgent,
    "web2_hunter": Web2HunterAgent,
    "web3_hunter": Web3HunterAgent,
    "validator": ValidatorAgent,
    "reporter": ReporterAgent,
    "memory": MemoryAgent,
}
