"""XSS surface analysis and benign reflected-marker checks.

Safety contract: active checks require explicit authorization, every URL is
scope checked before a request, and probes are inert unique markers. A plain
reflection is never treated as a bug. Confirmation requires the inert HTML
comment marker to survive unescaped in an executable HTML context, or an
unescaped delimiter breakout from a script or event-handler context.
"""

from __future__ import annotations

import html
import re
import uuid
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from .scope import ScopeViolation

_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\s*(?:\+=|=)")),
    ("outerHTML", re.compile(r"\.outerHTML\s*(?:\+=|=)")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"document\.write(?:ln)?\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("v-html", re.compile(r"\bv-html\b")),
    ("angular_innerHTML_binding", re.compile(r"\[innerHTML\]")),
    ("bypassSecurityTrustHtml", re.compile(r"bypassSecurityTrustHtml\s*\(")),
    ("jquery_html", re.compile(r"\.html\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function_constructor", re.compile(r"\bnew\s+Function\s*\(")),
)
_SOURCES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("location", re.compile(r"\b(?:window\.)?location\.(?:hash|search|href|pathname)\b")),
    ("document_url", re.compile(r"\bdocument\.(?:URL|documentURI|referrer|cookie)\b")),
    ("url_search_params", re.compile(r"\bURLSearchParams\b|searchParams\.get\s*\(")),
    ("post_message", re.compile(r"addEventListener\s*\(\s*[\"']message[\"']|\.data\b")),
    ("web_storage", re.compile(r"\b(?:localStorage|sessionStorage)\.getItem\s*\(")),
    ("route_params", re.compile(r"\b(?:useParams|route\.params|params\.)")),
)
_SANITIZERS = re.compile(
    r"DOMPurify\.sanitize|sanitizeHtml|sanitize-html|escapeHtml|textContent|"
    r"createTextNode|encodeURIComponent", re.IGNORECASE)


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def extract_dom_xss_surface(text: str, label: str = "bundle") -> dict[str, Any]:
    """Find DOM XSS sinks and nearby attacker-controlled sources."""
    sinks: list[dict[str, Any]] = []
    sources: list[dict[str, Any]] = []
    for name, pattern in _SOURCES:
        for match in pattern.finditer(text):
            sources.append({"kind": name, "label": label,
                            "line": _line_number(text, match.start()),
                            "offset": match.start()})
    for name, pattern in _SINKS:
        for match in pattern.finditer(text):
            start = max(0, match.start() - 600)
            end = min(len(text), match.end() + 600)
            window = text[start:end]
            nearby = sorted({s["kind"] for s in sources
                             if abs(s["offset"] - match.start()) <= 600})
            sanitized = bool(_SANITIZERS.search(window))
            confidence = 0.65 if nearby and not sanitized else 0.45
            if sanitized:
                confidence = 0.25
            sinks.append({
                "kind": name, "label": label,
                "line": _line_number(text, match.start()),
                "nearby_sources": nearby, "sanitizer_nearby": sanitized,
                "confidence": confidence,
                "excerpt": re.sub(r"\s+", " ", window)[:300],
            })
    return {"sinks": sinks,
            "sources": [{k: v for k, v in s.items() if k != "offset"}
                        for s in sources]}


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[str] = []
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.inline_scripts: list[str] = []
        self._form: dict[str, Any] | None = None
        self._script: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag == "script":
            if data.get("src"):
                self.scripts.append(data["src"] or "")
            else:
                self._script = []
        elif tag == "a" and data.get("href"):
            self.links.append(data["href"] or "")
        elif tag == "form":
            self._form = {"action": data.get("action") or "",
                          "method": (data.get("method") or "GET").upper(),
                          "params": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if data.get("name"):
                self._form["params"].append(data["name"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._script is not None:
            self.inline_scripts.append("".join(self._script))
            self._script = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)


def extract_html_surface(html_text: str, page_url: str) -> dict[str, Any]:
    parser = _PageParser()
    try:
        parser.feed(html.unescape(html_text))
    except Exception:
        pass
    scripts = sorted({urljoin(page_url, s) for s in parser.scripts})
    links = sorted({urljoin(page_url, s) for s in parser.links
                    if not s.startswith(("mailto:", "tel:", "javascript:"))})
    forms = []
    candidates: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add_candidate(url: str, param: str, source: str) -> None:
        key = (url.split("#")[0], param)
        if param and key not in seen:
            seen.add(key)
            candidates.append({"url": key[0], "param": param, "source": source})

    for link in links:
        for param, _ in parse_qsl(urlparse(link).query):
            add_candidate(link, param, "link")
    for param, _ in parse_qsl(urlparse(page_url).query):
        add_candidate(page_url, param, "page_url")
    for form in parser.forms:
        action = urljoin(page_url, form["action"] or page_url)
        forms.append({**form, "action": action})
        if form["method"] == "GET":
            for param in form["params"]:
                add_candidate(action, param, "get_form")
    dom = {"sinks": [], "sources": []}
    for index, script in enumerate(parser.inline_scripts):
        found = extract_dom_xss_surface(script, f"{page_url}#inline-{index}")
        dom["sinks"].extend(found["sinks"])
        dom["sources"].extend(found["sources"])
    return {"url": page_url, "scripts": scripts, "links": links,
            "forms": forms, "xss_candidates": candidates, "dom_xss": dom}


def _require_authorized(authorized: bool | None, default: bool) -> None:
    if (default if authorized is None else authorized) is not True:
        raise PermissionError("active XSS checks require authorized=True explicitly")


def _require_scope(scope: Any, url: str) -> None:
    checker = getattr(scope, "is_url_in_scope", None) or getattr(
        scope, "is_domain_in_scope", None)
    if checker is None or not checker(url):
        raise ScopeViolation(f"url out of scope: {url!r}")


def _with_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = [(k, v) for k, v in parse_qsl(parsed.query) if k != param]
    query.append((param, value))
    return urlunparse(parsed._replace(query=urlencode(query), fragment=""))


def classify_reflection(body: str, token: str, probe: str) -> dict[str, Any]:
    """Classify where an inert marker reflected and whether it broke context."""
    contexts: list[str] = []
    executable = False
    unescaped_probe = probe in body
    if token not in body:
        return {"reflected": False, "contexts": [], "executable_context": False,
                "unescaped_probe": False, "escaped_only": False}
    for match in re.finditer(re.escape(token), body):
        before = body[max(0, match.start() - 500):match.start()]
        lower = before.lower()
        if lower.rfind("<script") > lower.rfind("</script"):
            contexts.append("script")
            if unescaped_probe and ("<!--" in probe or '"' in probe or "'" in probe):
                executable = True
        elif re.search(r"\bon\w+\s*=\s*[\"'][^\"']*$", before, re.IGNORECASE):
            contexts.append("event_handler_attribute")
            executable = executable or unescaped_probe
        elif re.search(r"\b(?:href|src|action)\s*=\s*[\"'][^\"']*$", before,
                       re.IGNORECASE):
            contexts.append("url_attribute")
        elif re.search(r"<[a-z][^>]*$", before, re.IGNORECASE):
            contexts.append("tag_or_attribute")
            executable = executable or (unescaped_probe and "<!--" in probe)
        else:
            contexts.append("html_text")
            executable = executable or (unescaped_probe and "<!--" in probe)
    escaped_only = not unescaped_probe and (
        html.escape(probe, quote=True) in body or "&lt;" in body)
    return {"reflected": True, "contexts": sorted(set(contexts)),
            "executable_context": executable,
            "unescaped_probe": unescaped_probe, "escaped_only": escaped_only}


class ReflectedXssTester:
    """Benign reflected XSS differential using inert markers only."""

    def __init__(self, client: Any, scope: Any, authorized: bool = False) -> None:
        self.client, self.scope, self.authorized = client, scope, authorized
        self.request_count = 0
        self.stopped_hosts: set[str] = set()

    def test(self, url: str, param: str,
             authorized: bool | None = None) -> dict[str, Any]:
        _require_authorized(authorized, self.authorized)
        _require_scope(self.scope, url)
        host = urlparse(url).hostname or ""
        if host in self.stopped_hosts:
            return {"test": "reflected_xss_marker", "endpoint": url,
                    "verdict": "inconclusive",
                    "evidence": {"param": param, "skipped": "host stopped after 429 or WAF response"},
                    "finding": None}
        token = "sentinelxss" + uuid.uuid4().hex[:16]
        probe = f"<!--{token}-->"
        probe_url = _with_param(url, param, probe)
        _require_scope(self.scope, probe_url)
        self.request_count += 1
        try:
            response = self.client.request("GET", probe_url, {})
        except Exception as exc:
            self.stopped_hosts.add(host)
            return {"test": "reflected_xss_marker", "endpoint": url,
                    "verdict": "inconclusive",
                    "evidence": {"param": param, "probe_url": probe_url,
                                 "error": f"{type(exc).__name__}: {exc}",
                                 "note": "host stopped after transport error"},
                    "finding": None}
        body = response.text if hasattr(response, "text") else str(
            getattr(response, "body", ""))
        status = int(getattr(response, "status", 0) or 0)
        if status == 429 or status in (403, 503) and re.search(
                r"cloudflare|attention required|rate limit|too many requests",
                body, re.IGNORECASE):
            self.stopped_hosts.add(host)
        classification = classify_reflection(body, token, probe)
        content_type = ""
        headers = getattr(response, "headers", {}) or {}
        for key, value in headers.items():
            if key.lower() == "content-type":
                content_type = str(value)
        html_response = "html" in content_type.lower() or "<html" in body[:2000].lower()
        confirmed = bool(classification["executable_context"] and html_response
                         and status < 400)
        evidence = {
            "param": param, "probe_url": probe_url, "status": status,
            "content_type": content_type, "marker": token,
            "classification": classification,
            "body_excerpt": body[max(0, body.find(token) - 160):
                                 body.find(token) + 220] if token in body else "",
            "note": "inert HTML comment marker only, no script payload sent",
        }
        finding = None
        if confirmed:
            finding = {
                "title": f"Reflected HTML injection in {param} parameter",
                "severity": "medium", "cwe": "CWE-79", "component": url,
                "root_cause": "User input is reflected without output encoding "
                              "in an executable HTML context.",
                "description": "An inert HTML comment marker supplied in the "
                               f"{param} parameter was reflected unescaped.",
                "impact": "An attacker may inject markup into a victim browser "
                          "session on this origin.",
                "remediation": "Encode reflected input for its output context "
                               "and add a restrictive Content Security Policy.",
                "confidence": 0.85, "detector": "reflected_xss_marker",
                "vuln_class": "xss",
            }
            verdict = "confirmed"
        elif classification["reflected"]:
            verdict = "inconclusive"
        else:
            verdict = "not_vulnerable"
        return {"test": "reflected_xss_marker", "endpoint": url,
                "verdict": verdict, "evidence": evidence, "finding": finding}
