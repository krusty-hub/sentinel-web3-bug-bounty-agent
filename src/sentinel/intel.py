"""Protocol intelligence sheet assembly from recon clients and local data.

Assembly never raises on a source failure. Each source is recorded in
the sheet sources dict with a status of ok, missing_key, error, or
skipped, so a reader can tell what was actually checked.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from .hypotheses import seed_hypotheses
from .recon_clients import classify_admin, detect_proxy
from .secrets import classify_bundle

_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", "dist", "build", ".next",
    "vendor", "target", ".venv", "venv", "out", "cache",
}
_TEXT_SUFFIXES = {
    ".js", ".ts", ".tsx", ".jsx", ".py", ".sol", ".json", ".toml",
    ".yaml", ".yml", ".env", ".txt", ".md", ".sh", ".cfg", ".ini",
}
_MAX_SECRET_FILE_BYTES = 256 * 1024
_MAX_SECRET_FILES = 500


@dataclass
class ProtocolIntelligenceSheet:
    name: str = "unnamed"
    protocol_type: str = "generic"
    domains: list[str] = field(default_factory=list)
    tech_stack: dict[str, Any] = field(default_factory=dict)
    contracts: list[dict[str, Any]] = field(default_factory=list)
    roles_and_permissions: list[dict[str, Any]] = field(default_factory=list)
    economic_model: dict[str, Any] = field(default_factory=dict)
    trust_boundaries: list[str] = field(default_factory=list)
    attack_hypotheses: list[dict[str, Any]] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    repos: list[dict[str, Any]] = field(default_factory=list)
    audits: list[Any] = field(default_factory=list)
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProtocolIntelligenceSheet":
        allowed = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


def _scope_value(scope: Any, key: str, default: Any = None) -> Any:
    if isinstance(scope, dict):
        return scope.get(key, default)
    return getattr(scope, key, default)


def _contract_dicts(scope: Any, local: dict[str, Any]) -> list[dict[str, Any]]:
    contracts: list[dict[str, Any]] = []
    for item in _scope_value(scope, "contracts", []) or []:
        if isinstance(item, dict):
            contracts.append({
                "address": str(item.get("address", "")).lower(),
                "chain_id": item.get("chain_id"),
                "label": item.get("label", ""),
            })
        else:
            contracts.append({
                "address": str(getattr(item, "address", "")).lower(),
                "chain_id": getattr(item, "chain_id", None),
                "label": getattr(item, "label", ""),
            })
    for item in local.get("contracts") or []:
        if isinstance(item, dict) and item.get("address"):
            contracts.append(dict(item))
    seen: set[tuple[str, Any]] = set()
    unique = []
    for contract in contracts:
        key = (contract.get("address", ""), contract.get("chain_id"))
        if contract.get("address") and key not in seen:
            seen.add(key)
            unique.append(contract)
    return unique


def _base_domains(domains: list[str]) -> list[str]:
    bases: list[str] = []
    for domain in domains:
        base = str(domain).strip().lower()
        base = base.removeprefix("https://").removeprefix("http://")
        base = base.split("/")[0].lstrip("*.")
        if base and base not in bases:
            bases.append(base)
    return bases


def _is_missing_key(result: Any) -> bool:
    return isinstance(result, dict) and result.get("error") == "missing_key"


def build_intelligence_sheet(
    scope: Any,
    clients: dict[str, Any] | None = None,
    local_inputs: dict[str, Any] | None = None,
) -> ProtocolIntelligenceSheet:
    """Assemble a sheet from whatever clients and local inputs exist.

    Recognised client keys: crtsh, securitytrails, github, explorer,
    sourcify, defillama, rpc, blockscout, wayback, solodit. Unknown keys
    are recorded as skipped. Recognised local_inputs keys: repo_path,
    github_repos (list of "owner/name"), defillama_slug, contracts,
    audits, roles_and_permissions, economic_model, trust_boundaries,
    tech_stack, protocol_type.
    """
    clients = clients or {}
    local = local_inputs or {}
    protocol_type = str(
        local.get("protocol_type")
        or _scope_value(scope, "protocol_type", "generic")
        or "generic"
    ).lower()
    domains = [str(d) for d in (_scope_value(scope, "domains", []) or [])]
    sheet = ProtocolIntelligenceSheet(
        name=str(_scope_value(scope, "name", "unnamed") or "unnamed"),
        protocol_type=protocol_type,
        domains=domains,
        tech_stack=dict(local.get("tech_stack") or {}),
        contracts=_contract_dicts(scope, local),
        roles_and_permissions=list(local.get("roles_and_permissions") or []),
        economic_model=dict(local.get("economic_model") or {}),
        trust_boundaries=list(local.get("trust_boundaries") or []),
        audits=list(local.get("audits") or []),
    )
    bases = _base_domains(domains)

    def run_source(name: str, fn: Callable[[], Any] | None) -> Any:
        """Run one source, record status, return result or None."""
        client = clients.get(name)
        if client is None or fn is None:
            sheet.sources[name] = {
                "status": "skipped",
                "detail": "client not provided" if client is None
                else "nothing to query for this source",
            }
            return None
        status_fn = getattr(client, "status", None)
        if callable(status_fn):
            try:
                status = status_fn()
            except Exception as exc:  # status itself should not raise
                sheet.sources[name] = {
                    "status": "error", "detail": f"status failed: {exc}",
                }
                return None
            if isinstance(status, dict) and not status.get("configured", True):
                sheet.sources[name] = {
                    "status": "missing_key",
                    "detail": status.get("detail", "not configured"),
                }
                return None
        try:
            result = fn(client)
        except Exception as exc:
            sheet.sources[name] = {
                "status": "error",
                "detail": f"{type(exc).__name__}: {exc}",
            }
            return None
        if _is_missing_key(result):
            sheet.sources[name] = {
                "status": "missing_key",
                "detail": result.get("detail", "missing key"),
            }
            return None
        if isinstance(result, dict) and result.get("error"):
            sheet.sources[name] = {
                "status": "error", "detail": str(result["error"]),
            }
            return result
        sheet.sources[name] = {"status": "ok", "detail": "completed"}
        return result

    def collect_subdomains(client: Any) -> list[str]:
        found: list[str] = []
        for base in bases:
            result = client.subdomains(base)
            if _is_missing_key(result):
                return result  # type: ignore[return-value]
            if isinstance(result, list):
                found.extend(str(s) for s in result)
        checker = getattr(scope, "is_domain_in_scope", None)
        if callable(checker):
            found = [s for s in found if checker(s)]
        sheet.subdomains = sorted(set(sheet.subdomains) | set(found))
        return found

    run_source("crtsh", collect_subdomains if bases else None)
    run_source("securitytrails", collect_subdomains if bases else None)

    github_repos = local.get("github_repos") or []

    def collect_repos(client: Any) -> list[dict[str, Any]]:
        for entry in github_repos:
            if isinstance(entry, dict):
                owner, name = entry.get("owner", ""), entry.get("name", "")
            else:
                owner, _, name = str(entry).partition("/")
            if owner and name:
                sheet.repos.append(client.repo(owner, name))
        return sheet.repos

    run_source("github", collect_repos if github_repos else None)

    def collect_explorer(client: Any) -> list[dict[str, Any]]:
        for contract in sheet.contracts:
            source = client.contract_source(contract["address"])
            if _is_missing_key(source):
                return source  # type: ignore[return-value]
            if isinstance(source, dict) and not source.get("error"):
                contract["contract_name"] = source.get("ContractName", "")
                contract["compiler"] = source.get("CompilerVersion", "")
                contract["verified"] = bool(source.get("SourceCode"))
                contract["proxy"] = source.get("Proxy")
                contract["implementation"] = source.get("Implementation")
        return sheet.contracts

    run_source("explorer", collect_explorer if sheet.contracts else None)

    def collect_sourcify(client: Any) -> list[dict[str, Any]]:
        for contract in sheet.contracts:
            result = client.check(
                contract["address"], int(contract.get("chain_id") or 1)
            )
            if isinstance(result, dict):
                contract["sourcify_status"] = result.get("status")
        return sheet.contracts

    run_source("sourcify", collect_sourcify if sheet.contracts else None)

    def collect_rpc(client: Any) -> list[dict[str, Any]]:
        for contract in sheet.contracts:
            proxy = detect_proxy(client, contract["address"])
            contract["proxy_info"] = proxy
            admin = proxy.get("admin")
            if admin:
                code = None
                try:
                    code = client.eth_get_code(admin)
                except Exception:
                    code = None
                classification = classify_admin(admin, code)
                contract["admin"] = admin
                contract["admin_classification"] = classification
                sheet.roles_and_permissions.append({
                    "role": "proxy_admin",
                    "address": admin,
                    "contract": contract["address"],
                    "classification": classification["classification"],
                })
        return sheet.contracts

    run_source("rpc", collect_rpc if sheet.contracts else None)

    def collect_blockscout(client: Any) -> list[dict[str, Any]]:
        for contract in sheet.contracts:
            info = client.address_info(contract["address"])
            if isinstance(info, dict) and not info.get("error"):
                contract["blockscout"] = {
                    "is_contract": info.get("is_contract"),
                    "is_verified": info.get("is_verified"),
                    "name": info.get("name"),
                }
        return sheet.contracts

    run_source(
        "blockscout", collect_blockscout if sheet.contracts else None
    )

    slug = local.get("defillama_slug")

    def collect_defillama(client: Any) -> dict[str, Any]:
        protocol = client.protocol(str(slug))
        if isinstance(protocol, dict) and not protocol.get("error"):
            sheet.economic_model.setdefault("defillama_slug", slug)
            if protocol.get("tvl") is not None:
                sheet.economic_model["tvl"] = protocol["tvl"]
            if protocol.get("category"):
                sheet.economic_model["category"] = protocol["category"]
            for link in protocol.get("audit_links") or []:
                sheet.audits.append({"source": "defillama", "url": link})
        tvl = client.tvl(str(slug))
        if isinstance(tvl, dict) and tvl.get("tvl") is not None:
            sheet.economic_model["tvl_current"] = tvl["tvl"]
        return protocol

    run_source("defillama", collect_defillama if slug else None)

    def collect_wayback(client: Any) -> Any:
        result = client.snapshots(f"https://{bases[0]}", limit=5)
        sheet.extra["wayback_snapshots"] = result
        return result

    run_source("wayback", collect_wayback if bases else None)

    def collect_solodit(client: Any) -> Any:
        result = client.search(sheet.name)
        sheet.extra["solodit"] = result
        return result

    run_source("solodit", collect_solodit)

    for name in clients:
        if name not in sheet.sources:
            sheet.sources[name] = {
                "status": "skipped",
                "detail": "no sheet mapping for this client key",
            }

    repo_path = local.get("repo_path")
    if repo_path:
        try:
            analysis = analyze_local_repo(str(repo_path))
        except Exception as exc:
            sheet.sources["local_repo"] = {
                "status": "error",
                "detail": f"{type(exc).__name__}: {exc}",
            }
        else:
            if analysis.get("error"):
                sheet.sources["local_repo"] = {
                    "status": "error", "detail": str(analysis["error"]),
                }
            else:
                sheet.sources["local_repo"] = {
                    "status": "ok", "detail": "completed",
                }
                sheet.tech_stack.update(analysis.get("tech_stack") or {})
                sheet.extra["local_repo"] = {
                    "inventory": analysis.get("inventory"),
                    "secrets": analysis.get("secrets"),
                    "files_scanned": analysis.get("files_scanned"),
                }
                secret_hits = [
                    h for h in analysis.get("secrets") or []
                    if h.get("classification") == "secret"
                ]
                if secret_hits:
                    sheet.anomalies.append({
                        "kind": "secret_in_repo",
                        "detail": (
                            f"{len(secret_hits)} secret-classified values "
                            "found in local repo, redacted in extra"
                        ),
                        "count": len(secret_hits),
                    })
    else:
        sheet.sources["local_repo"] = {
            "status": "skipped", "detail": "no repo_path in local_inputs",
        }

    sheet.anomalies.extend(_contract_anomalies(sheet.contracts))
    sheet.attack_hypotheses = _seed_hypotheses(protocol_type, sheet.anomalies)
    if not sheet.trust_boundaries:
        sheet.trust_boundaries = _default_trust_boundaries(sheet)
    return sheet


def _contract_anomalies(
    contracts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    for contract in contracts:
        address = contract.get("address", "")
        classification = (
            (contract.get("admin_classification") or {}).get("classification")
            or contract.get("admin_type")
        )
        if classification == "eoa":
            anomalies.append({
                "kind": "eoa_admin",
                "contract": address,
                "detail": "admin appears to be a single externally owned "
                          "account, one key controls upgrades or config",
            })
        if contract.get("verified") is False:
            anomalies.append({
                "kind": "unverified_contract",
                "contract": address,
                "detail": "explorer reports no verified source code",
            })
        proxy_info = contract.get("proxy_info") or {}
        is_proxy = bool(proxy_info.get("is_proxy")) or bool(
            contract.get("is_proxy")
        )
        if is_proxy and classification != "timelock":
            anomalies.append({
                "kind": "proxy_without_timelock",
                "contract": address,
                "detail": "upgradeable proxy with no timelock admin "
                          "detected, upgrades can land immediately",
            })
    return anomalies


def _seed_hypotheses(
    protocol_type: str, anomalies: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    try:
        hypotheses = [h.to_dict() for h in seed_hypotheses(protocol_type)]
    except Exception:
        hypotheses = []
    anomaly_hypotheses = {
        "eoa_admin": (
            "Single key admin compromise leads to full protocol control",
            "Check what the admin key can change and whether a multisig "
            "or timelock migration is planned",
        ),
        "unverified_contract": (
            "Unverified bytecode hides privileged or malicious logic",
            "Compare deployed bytecode against any published source and "
            "extract selectors for review",
        ),
        "proxy_without_timelock": (
            "Instant proxy upgrade can replace logic without user exit time",
            "Check upgrade authority, delay, and announcement process",
        ),
        "secret_in_repo": (
            "Leaked secret in repo grants backend or deployer access",
            "Classify each hit, check rotation, and trace what it unlocks",
        ),
    }
    seen_kinds = {a.get("kind") for a in anomalies}
    for kind in sorted(seen_kinds):
        if kind in anomaly_hypotheses:
            title, check = anomaly_hypotheses[kind]
            hypotheses.append({
                "title": title,
                "protocol_type": protocol_type,
                "severity_score": 9.0,
                "likelihood": 0.4,
                "rationale": f"Seeded from observed anomaly: {kind}",
                "checks": [check],
                "score": 3.6,
                "source_anomaly": kind,
            })
    return sorted(
        hypotheses, key=lambda h: h.get("score", 0), reverse=True
    )


def _default_trust_boundaries(
    sheet: ProtocolIntelligenceSheet,
) -> list[str]:
    boundaries = []
    if sheet.contracts:
        boundaries.append(
            "Users trust contract admin and upgrade authority listed in "
            "roles_and_permissions"
        )
    if sheet.domains:
        boundaries.append(
            "Users trust the web frontend and its API to construct "
            "honest transactions"
        )
    if sheet.repos:
        boundaries.append(
            "Deployed code is assumed to match the public repos listed"
        )
    return boundaries


def analyze_local_repo(path: str) -> dict[str, Any]:
    """Detect tech stack, scan for secrets, and inventory a local repo.

    Secret scanning reuses sentinel.secrets.classify_bundle over text
    files, size capped, skipping .git, node_modules, and build output.
    Hits are redacted by that module before they reach here.
    """
    root = Path(path)
    if not root.is_dir():
        return {"error": "not_found", "path": str(path)}
    tech: dict[str, Any] = {"languages": [], "frameworks": [], "tools": []}
    inventory: dict[str, Any] = {
        "total_files": 0, "total_bytes": 0, "by_extension": {},
    }
    secrets: list[dict[str, Any]] = []
    files_scanned = 0
    solidity_pragmas: set[str] = set()

    all_files: list[Path] = []
    for current, dirs, files in _walk(root):
        for name in files:
            all_files.append(current / name)
    for file_path in all_files:
        try:
            size = file_path.stat().st_size
        except OSError:
            continue
        inventory["total_files"] += 1
        inventory["total_bytes"] += size
        ext = file_path.suffix.lower() or "(none)"
        inventory["by_extension"][ext] = (
            inventory["by_extension"].get(ext, 0) + 1
        )
        if (
            files_scanned < _MAX_SECRET_FILES
            and size <= _MAX_SECRET_FILE_BYTES
            and (ext in _TEXT_SUFFIXES or file_path.name.startswith(".env"))
        ):
            try:
                text = file_path.read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError:
                continue
            files_scanned += 1
            for hit in classify_bundle(text):
                entry = hit.to_dict()
                entry["file"] = str(file_path.relative_to(root))
                secrets.append(entry)
            if ext == ".sol":
                for pragma in re.findall(
                    r"pragma\s+solidity\s+([^;]+);", text
                ):
                    solidity_pragmas.add(pragma.strip())

    _detect_package_json(root, tech)
    if (root / "foundry.toml").exists():
        tech["tools"].append("foundry")
        text = _read_small(root / "foundry.toml")
        match = re.search(r"solc(?:_version)?\s*=\s*\"([^\"]+)\"", text)
        if match:
            tech["solc_version"] = match.group(1)
    if any(root.glob("hardhat.config.*")):
        tech["tools"].append("hardhat")
    if (root / "requirements.txt").exists() or (
        root / "pyproject.toml"
    ).exists():
        tech["languages"].append("python")
        deps = _read_small(root / "requirements.txt")
        tech["python_dependencies"] = [
            line.strip() for line in deps.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ][:50]
    if (root / "go.mod").exists():
        tech["languages"].append("go")
    if (root / "Cargo.toml").exists():
        tech["languages"].append("rust")
    if (root / "Dockerfile").exists():
        tech["tools"].append("docker")
        match = re.search(
            r"(?m)^FROM\s+(\S+)", _read_small(root / "Dockerfile")
        )
        if match:
            tech["docker_base"] = match.group(1)
    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.is_dir():
        workflows = sorted(
            p.name for p in workflows_dir.iterdir() if p.is_file()
        )
        if workflows:
            tech["tools"].append("github_actions")
            tech["ci_workflows"] = workflows
    ext_map = {
        ".sol": "solidity", ".ts": "typescript", ".tsx": "typescript",
        ".js": "javascript", ".py": "python", ".rs": "rust", ".go": "go",
    }
    for ext, language in ext_map.items():
        if inventory["by_extension"].get(ext) and (
            language not in tech["languages"]
        ):
            tech["languages"].append(language)
    if solidity_pragmas:
        tech["solidity_pragmas"] = sorted(solidity_pragmas)
    tech["languages"] = sorted(set(tech["languages"]))
    tech["frameworks"] = sorted(set(tech["frameworks"]))
    tech["tools"] = sorted(set(tech["tools"]))
    inventory["by_extension"] = dict(
        sorted(
            inventory["by_extension"].items(),
            key=lambda kv: kv[1], reverse=True,
        )
    )
    return {
        "path": str(root),
        "tech_stack": tech,
        "secrets": secrets,
        "inventory": inventory,
        "files_scanned": files_scanned,
    }


def _walk(root: Path):
    import os

    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        yield Path(current), dirs, files


def _read_small(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return ""


_FRAMEWORK_DEPS = {
    "next": "nextjs", "react": "react", "vue": "vue",
    "@angular/core": "angular", "express": "express",
    "hardhat": "hardhat", "ethers": "ethers", "viem": "viem",
    "wagmi": "wagmi", "@openzeppelin/contracts": "openzeppelin",
    "@supabase/supabase-js": "supabase", "firebase": "firebase",
    "svelte": "svelte", "nuxt": "nuxt",
}


def _detect_package_json(root: Path, tech: dict[str, Any]) -> None:
    package_file = root / "package.json"
    if not package_file.exists():
        return
    tech["languages"].append("javascript")
    try:
        package = json.loads(_read_small(package_file))
    except ValueError:
        tech["package_json_error"] = "invalid_json"
        return
    deps: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies"):
        if isinstance(package.get(key), dict):
            deps.update(package[key])
    tech["node_dependencies"] = sorted(deps)[:100]
    for dep, framework in _FRAMEWORK_DEPS.items():
        if dep in deps:
            tech["frameworks"].append(framework)
    if "hardhat" in deps:
        tech["tools"].append("hardhat")
    if "typescript" in deps:
        tech["languages"].append("typescript")
    if isinstance(package.get("scripts"), dict):
        tech["package_scripts"] = sorted(package["scripts"])[:50]
