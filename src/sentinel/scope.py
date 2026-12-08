"""Scope parsing and hard scope enforcement.

Supported inputs:
- JSON (object with name/domains/contracts/chain_ids/exclusions)
- A small, documented YAML subset (maps, lists, scalars, inline lists)
- Plain text lines (``domain: x``, ``contract: 0x.. chain 1``, bare values)

Enforcement is deny-by-default: anything not explicitly in scope, or
explicitly excluded, is out of scope.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
DOMAIN_RE = re.compile(
    r"^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$", re.IGNORECASE
)

CHAIN_NAMES = {
    "ethereum": 1, "mainnet": 1, "optimism": 10, "bnb": 56, "bsc": 56,
    "polygon": 137, "base": 8453, "arbitrum": 42161, "avalanche": 43114,
    "sepolia": 11155111, "solana": 900001, "solana-devnet": 900002,
}
SOLANA_CHAIN_ID = 900001
SOLANA_ADDRESS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


class ScopeViolation(Exception):
    """Raised when an action targets something outside the defined scope."""


@dataclass
class ContractScope:
    address: str
    chain_id: int | None = None
    label: str = ""

    def __post_init__(self) -> None:
        raw = self.address.strip()
        if ADDRESS_RE.match(raw):
            self.address = raw.lower()
        elif SOLANA_ADDRESS_RE.match(raw):
            self.address = raw  # base58 is case sensitive
            if self.chain_id is None:
                self.chain_id = SOLANA_CHAIN_ID
        else:
            raise ValueError(f"invalid contract address: {self.address!r}")


@dataclass
class Scope:
    name: str = "unnamed"
    protocol_type: str = "generic"
    domains: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)
    contracts: list[ContractScope] = field(default_factory=list)
    chain_ids: list[int] = field(default_factory=list)
    known_issues: list[str] = field(default_factory=list)
    platform: str = "generic"
    rewards: dict[str, Any] = field(default_factory=dict)
    rules: dict[str, Any] = field(default_factory=dict)
    solana_programs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.domains = [_norm_domain(d) for d in self.domains]
        self.excluded_domains = [_norm_domain(d) for d in self.excluded_domains]
        self.chain_ids = sorted({int(c) for c in self.chain_ids})
        for c in self.contracts:
            if c.chain_id is not None and c.chain_id not in self.chain_ids:
                self.chain_ids.append(c.chain_id)
        self.chain_ids.sort()
        for prog in self.solana_programs:
            if not any(c.address == prog for c in self.contracts):
                self.contracts.append(ContractScope(prog, SOLANA_CHAIN_ID, "solana program"))
        if self.solana_programs and SOLANA_CHAIN_ID not in self.chain_ids:
            self.chain_ids.append(SOLANA_CHAIN_ID); self.chain_ids.sort()

    # -- enforcement -----------------------------------------------------
    def is_domain_in_scope(self, host_or_url: str) -> bool:
        host = _extract_host(host_or_url)
        if not host:
            return False
        if any(_domain_matches(host, ex) for ex in self.excluded_domains):
            return False
        return any(_domain_matches(host, allowed) for allowed in self.domains)

    def is_chain_in_scope(self, chain_id: int) -> bool:
        return int(chain_id) in self.chain_ids

    def is_contract_in_scope(self, address: str, chain_id: int | None = None) -> bool:
        raw = address.strip()
        addr = raw.lower() if ADDRESS_RE.match(raw) else raw
        if not (ADDRESS_RE.match(addr) or SOLANA_ADDRESS_RE.match(addr)):
            return False
        for c in self.contracts:
            if c.address != addr:
                continue
            if chain_id is None or c.chain_id is None or c.chain_id == int(chain_id):
                return True
        return False

    def is_url_in_scope(self, url: str) -> bool:
        return self.is_domain_in_scope(url)

    def require_url(self, url: str) -> str:
        return self.require_domain(url)

    def require_domain(self, host_or_url: str) -> str:
        if not self.is_domain_in_scope(host_or_url):
            raise ScopeViolation(f"domain out of scope: {host_or_url!r}")
        return _extract_host(host_or_url)

    def require_contract(self, address: str, chain_id: int | None = None) -> None:
        if not self.is_contract_in_scope(address, chain_id):
            raise ScopeViolation(
                f"contract out of scope: {address!r} chain={chain_id!r}"
            )

    def require_chain(self, chain_id: int) -> None:
        if not self.is_chain_in_scope(chain_id):
            raise ScopeViolation(f"chain out of scope: {chain_id!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "protocol_type": self.protocol_type,
            "domains": list(self.domains),
            "excluded_domains": list(self.excluded_domains),
            "contracts": [
                {"address": c.address, "chain_id": c.chain_id, "label": c.label}
                for c in self.contracts
            ],
            "chain_ids": list(self.chain_ids),
            "known_issues": list(self.known_issues),
            "platform": self.platform,
            "rewards": dict(self.rewards),
            "rules": dict(self.rules),
            "solana_programs": list(self.solana_programs),
        }


def _norm_domain(value: str) -> str:
    host = _extract_host(str(value).strip())
    return host


def _extract_host(value: str) -> str:
    v = value.strip().lower()
    if "://" in v:
        v = urlparse(v).hostname or ""
    else:
        v = v.split("/")[0].split(":")[0]
    return v.rstrip(".")


def _domain_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host != base and host.endswith("." + base)
    return host == pattern or host.endswith("." + pattern)


# -- parsing -------------------------------------------------------------

def parse_scope_file(path: str | Path) -> Scope:
    p = Path(path)
    return parse_scope_text(p.read_text(encoding="utf-8"), filename=p.name)


def parse_scope_text(text: str, filename: str = "") -> Scope:
    stripped = text.strip()
    if not stripped:
        raise ValueError("empty scope definition")
    lower = filename.lower()
    if lower.endswith(".json") or stripped.startswith("{"):
        return _scope_from_mapping(json.loads(stripped))
    if lower.endswith((".yaml", ".yml")):
        return _scope_from_mapping(parse_yaml_subset(stripped))
    # Heuristic: YAML-looking text (key: value with list items) vs plain lines.
    if re.search(r"(?m)^(domains|contracts|chain_ids|excluded_domains)\s*:", stripped):
        return _scope_from_mapping(parse_yaml_subset(stripped))
    return _parse_plain(stripped)


def _chain_id(value: Any) -> int:
    if isinstance(value, int):
        return value
    s = str(value).strip().lower()
    if s in CHAIN_NAMES:
        return CHAIN_NAMES[s]
    return int(s)


def _scope_from_mapping(data: dict[str, Any]) -> Scope:
    if not isinstance(data, dict):
        raise ValueError("scope must be a mapping/object")
    contracts: list[ContractScope] = []
    for item in data.get("contracts") or []:
        if isinstance(item, str):
            contracts.append(ContractScope(item))
        elif isinstance(item, dict):
            chain = item.get("chain_id", item.get("chain"))
            contracts.append(ContractScope(
                address=str(item["address"]),
                chain_id=_chain_id(chain) if chain is not None else None,
                label=str(item.get("label", "")),
            ))
        else:
            raise ValueError(f"invalid contract entry: {item!r}")
    exclusions = data.get("excluded_domains") or data.get("exclusions") or []
    if isinstance(exclusions, dict):
        exclusions = exclusions.get("domains") or []
    chains = data.get("chain_ids") or data.get("chains") or []
    domains = [str(d) for d in (data.get("domains") or [])]
    solana_programs = [str(x) for x in (data.get("solana_programs") or [])]
    # Platform asset lists: Immunefi assets, HackenProof scope/targets.
    for key in ("assets", "scope", "targets", "in_scope"):
        for item in data.get(key) or []:
            if isinstance(item, str):
                if ADDRESS_RE.match(item.strip()):
                    contracts.append(ContractScope(item))
                elif SOLANA_ADDRESS_RE.match(item.strip()) and "." not in item:
                    solana_programs.append(item.strip())
                else:
                    domains.append(item)
            elif isinstance(item, dict):
                if item.get("out_of_scope") or str(item.get("type","")).lower() == "out_of_scope":
                    continue
                url = item.get("url") or item.get("domain") or item.get("host")
                addr = item.get("address") or item.get("contract")
                chain = item.get("chain_id", item.get("chain"))
                if addr:
                    contracts.append(ContractScope(str(addr), _chain_id(chain) if chain is not None else None, str(item.get("label",""))))
                elif url:
                    if ADDRESS_RE.match(str(url).strip()):
                        contracts.append(ContractScope(str(url)))
                    else:
                        domains.append(str(url))
    rewards = data.get("rewards") or data.get("reward_tiers") or {}
    rules = data.get("rules") or data.get("program_rules") or {}
    return Scope(
        name=str(data.get("name", "unnamed")),
        protocol_type=str(data.get("protocol_type", data.get("type", "generic"))).lower(),
        domains=domains,
        excluded_domains=[str(d) for d in exclusions],
        contracts=contracts,
        chain_ids=[_chain_id(c) for c in chains],
        known_issues=[str(k) for k in (data.get("known_issues") or [])],
        platform=str(data.get("platform", "generic")).lower(),
        rewards=rewards if isinstance(rewards, dict) else {"tiers": rewards},
        rules=rules if isinstance(rules, dict) else {"notes": rules},
        solana_programs=solana_programs,
    )


def _parse_plain(text: str) -> Scope:
    scope = Scope()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("name:"):
            scope.name = line.split(":", 1)[1].strip()
        elif low.startswith(("protocol:", "protocol_type:", "type:")):
            scope.protocol_type = line.split(":", 1)[1].strip().lower()
        elif low.startswith(("exclude:", "excluded:", "out-of-scope:", "out_of_scope:")):
            scope.excluded_domains.append(line.split(":", 1)[1].strip())
        elif low.startswith("domain:"):
            scope.domains.append(line.split(":", 1)[1].strip())
        elif low.startswith("chain:"):
            scope.chain_ids.append(_chain_id(line.split(":", 1)[1].strip()))
        elif low.startswith(("solana:", "program:")):
            scope.solana_programs.append(line.split(":", 1)[1].strip())
        elif low.startswith("platform:"):
            scope.platform = line.split(":", 1)[1].strip().lower()
        elif low.startswith("contract:"):
            rest = line.split(":", 1)[1].strip()
            scope.contracts.append(_parse_contract_token(rest))
        elif ADDRESS_RE.match(line):
            scope.contracts.append(ContractScope(line))
        elif DOMAIN_RE.match(line) or line.startswith("*."):
            scope.domains.append(line)
        else:
            raise ValueError(f"unrecognised scope line: {raw!r}")
    scope.__post_init__()
    return scope


def _parse_contract_token(rest: str) -> ContractScope:
    parts = rest.replace(",", " ").split()
    address = parts[0]
    chain_id = None
    label = ""
    i = 1
    while i < len(parts):
        tok = parts[i].lower()
        if tok in ("chain", "chain_id", "on") and i + 1 < len(parts):
            chain_id = _chain_id(parts[i + 1])
            i += 2
        else:
            label = (label + " " + parts[i]).strip()
            i += 1
    return ContractScope(address, chain_id, label)


# -- YAML subset ---------------------------------------------------------
# Supports: nested maps by indentation, lists with "- ", list items that are
# maps ("- address: 0x.." followed by indented keys), inline lists [a, b],
# quoted/plain scalars, ints, booleans, null, and # comments.
# Anchors, multiline strings, and flow maps are intentionally unsupported.

def parse_yaml_subset(text: str) -> dict[str, Any]:
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw.strip()))
    if not lines:
        return {}
    value, idx = _yaml_block(lines, 0, lines[0][0])
    if idx != len(lines):
        raise ValueError(f"could not parse YAML near: {lines[idx][1]!r}")
    if not isinstance(value, dict):
        raise ValueError("top-level YAML scope must be a mapping")
    return value


def _yaml_block(lines, i, indent):
    if lines[i][1].startswith("- " ) or lines[i][1] == "-":
        return _yaml_list(lines, i, indent)
    return _yaml_map(lines, i, indent)


def _yaml_map(lines, i, indent):
    out: dict[str, Any] = {}
    while i < len(lines):
        ind, content = lines[i]
        if ind < indent or content.startswith("- "):
            break
        if ind > indent:
            raise ValueError(f"bad indentation near: {content!r}")
        key, sep, rest = content.partition(":")
        if not sep:
            raise ValueError(f"expected 'key: value', got: {content!r}")
        key, rest = key.strip(), rest.strip()
        i += 1
        if rest:
            out[key] = _yaml_scalar(rest)
        elif i < len(lines) and lines[i][0] > indent:
            out[key], i = _yaml_block(lines, i, lines[i][0])
        elif i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            out[key], i = _yaml_list(lines, i, indent)
        else:
            out[key] = None
    return out, i


def _yaml_list(lines, i, indent):
    out: list[Any] = []
    while i < len(lines):
        ind, content = lines[i]
        if ind != indent or not (content.startswith("- ") or content == "-"):
            break
        item = content[1:].strip()
        i += 1
        if not item:
            if i < len(lines) and lines[i][0] > indent:
                value, i = _yaml_block(lines, i, lines[i][0])
                out.append(value)
            else:
                out.append(None)
        elif ":" in item and not item.startswith(("http://", "https://")):
            # Map item: first pair on the dash line, rest indented deeper.
            sub = [(indent + 2, item)]
            while i < len(lines) and lines[i][0] > indent:
                sub.append(lines[i])
                i += 1
            value, used = _yaml_map(sub, 0, indent + 2)
            if used != len(sub):
                raise ValueError(f"could not parse list item near: {item!r}")
            out.append(value)
        else:
            out.append(_yaml_scalar(item))
    return out, i


def _yaml_scalar(value: str) -> Any:
    v = value.strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [_yaml_scalar(p) for p in inner.split(",")] if inner else []
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        return v[1:-1]
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", "none"):
        return None
    try:
        return int(v)
    except ValueError:
        return v
