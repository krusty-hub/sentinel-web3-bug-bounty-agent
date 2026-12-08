"""Passive recon from local inputs.

Network access happens only when the caller explicitly passes
``enable_crtsh=True``. Everything else works from operator-supplied local
data (scope file, subdomain lists) and is filtered through scope rules.
"""

from __future__ import annotations

import json
import urllib.request
from collections.abc import Callable, Iterable

from .ratelimit import RateLimiter
from .scope import Scope
from .tig import TIG

Fetcher = Callable[[str], bytes]


def _default_fetcher(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel/1.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - opt-in
        return resp.read()


def fetch_crtsh_subdomains(domain: str, fetcher: Fetcher | None = None,
                           limiter: RateLimiter | None = None) -> list[str]:
    """Query crt.sh certificate transparency for subdomains of ``domain``."""
    if limiter is not None:
        limiter.wait("crt.sh")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    raw = (fetcher or _default_fetcher)(url)
    entries = json.loads(raw.decode("utf-8", "replace"))
    names: set[str] = set()
    for entry in entries:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name:
                names.add(name)
    return sorted(names)


def passive_recon(
    scope: Scope,
    tig: TIG,
    local_subdomains: Iterable[str] = (),
    enable_crtsh: bool = False,
    fetcher: Fetcher | None = None,
    limiter: RateLimiter | None = None,
) -> dict:
    """Seed the TIG from scope plus local inputs. Returns a summary dict."""
    target_id = tig.add_node("target", scope.name, {
        "protocol_type": scope.protocol_type,
        "domains": scope.domains,
        "chain_ids": scope.chain_ids,
    })

    discovered: set[str] = set()
    for name in local_subdomains:
        host = name.strip().lower().lstrip("*.")
        if host and scope.is_domain_in_scope(host):
            discovered.add(host)

    if enable_crtsh:
        for domain in scope.domains:
            base = domain[2:] if domain.startswith("*.") else domain
            for host in fetch_crtsh_subdomains(base, fetcher, limiter):
                if scope.is_domain_in_scope(host):
                    discovered.add(host)

    for host in sorted(discovered):
        node_id = tig.add_node("domain", host, {"source": "passive_recon"})
        tig.add_edge(target_id, node_id, "has_domain")

    for contract in scope.contracts:
        node_id = tig.add_node("contract", contract.address, {
            "chain_id": contract.chain_id, "label": contract.label,
        })
        tig.add_edge(target_id, node_id, "has_contract")

    tig.audit("recon", "passive_recon_complete",
              f"domains={len(discovered)} contracts={len(scope.contracts)} "
              f"crtsh={'on' if enable_crtsh else 'off'}")
    return {
        "target": scope.name,
        "domains": sorted(discovered),
        "contracts": [c.address for c in scope.contracts],
        "crtsh_enabled": enable_crtsh,
    }
