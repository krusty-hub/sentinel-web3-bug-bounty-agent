"""Passive recon clients for third-party APIs, plus on-chain helpers.

Every client takes an HttpClient and issues scope-exempt requests to the
third-party API host (never directly to a target). API keys come from
environment variables, with explicit constructor overrides for tests.
A client that needs a key it does not have reports that honestly via
status() and returns a status dict from its methods instead of raising
or pretending to work.
"""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any
from urllib.parse import quote, urlencode

from .http_client import HttpClient

EIP1967_IMPL_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)
EIP1967_ADMIN_SLOT = (
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
)
EIP1967_BEACON_SLOT = (
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
)
EIP1822_PROXIABLE_SLOT = (
    "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
)

ZERO_ADDRESS = "0x" + "0" * 40
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _env(name: str, override: str | None) -> str | None:
    if override:
        return override
    value = os.environ.get(name, "").strip()
    return value or None


class _BaseClient:
    """Shared helpers. Subclasses set _configured and _detail."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http
        self._configured = True
        self._detail = "configured"

    def status(self) -> dict[str, Any]:
        return {"configured": self._configured, "detail": self._detail}

    def _unconfigured(self) -> dict[str, Any]:
        return {
            "configured": False,
            "detail": self._detail,
            "error": "missing_key",
        }

    def _get_json(
        self, url: str, headers: dict[str, str] | None = None
    ) -> Any:
        response = self.http.get(url, headers=headers, scope_exempt=True)
        if response.status >= 400:
            return {
                "error": f"http_{response.status}",
                "status": response.status,
                "body": response.text[:500],
            }
        try:
            return response.json()
        except (ValueError, json.JSONDecodeError):
            return {"error": "invalid_json", "body": response.text[:500]}

    def _post_json(
        self,
        url: str,
        payload: Any,
        headers: dict[str, str] | None = None,
    ) -> Any:
        response = self.http.post(
            url, headers=headers, json_body=payload, scope_exempt=True
        )
        if response.status >= 400:
            return {
                "error": f"http_{response.status}",
                "status": response.status,
                "body": response.text[:500],
            }
        try:
            return response.json()
        except (ValueError, json.JSONDecodeError):
            return {"error": "invalid_json", "body": response.text[:500]}


class CrtShClient(_BaseClient):
    """Certificate transparency subdomains from crt.sh. No key needed."""

    def __init__(self, http: HttpClient) -> None:
        super().__init__(http)
        self._detail = "crt.sh public API, no key required"

    def subdomains(self, domain: str) -> list[str] | dict[str, Any]:
        domain = domain.strip().lower().lstrip("*.")
        url = "https://crt.sh/?" + urlencode(
            {"q": f"%.{domain}", "output": "json"}
        )
        data = self._get_json(url)
        if isinstance(data, dict):
            return data
        found: set[str] = set()
        for entry in data if isinstance(data, list) else []:
            if not isinstance(entry, dict):
                continue
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name == domain or name.endswith("." + domain):
                    found.add(name)
        return sorted(found)


class WaybackClient(_BaseClient):
    """Archived snapshots from the Wayback CDX API. No key needed."""

    def __init__(self, http: HttpClient) -> None:
        super().__init__(http)
        self._detail = "web.archive.org CDX API, no key required"

    def snapshots(
        self, url: str, limit: int = 10
    ) -> list[dict[str, Any]] | dict[str, Any]:
        query = urlencode({
            "url": url,
            "output": "json",
            "limit": int(limit),
            "fl": "timestamp,original,statuscode,mimetype,digest",
            "collapse": "digest",
        })
        data = self._get_json(f"https://web.archive.org/cdx/search/cdx?{query}")
        if isinstance(data, dict):
            return data
        if not isinstance(data, list) or not data:
            return []
        header, rows = data[0], data[1:]
        snapshots = []
        for row in rows:
            if isinstance(row, list) and len(row) == len(header):
                snapshots.append(dict(zip(header, row)))
        return snapshots


class GitHubClient(_BaseClient):
    """GitHub REST API. Token optional, raises rate limits when present."""

    def __init__(self, http: HttpClient, token: str | None = None) -> None:
        super().__init__(http)
        self.token = _env("GITHUB_TOKEN", token)
        self._configured = True
        self._detail = (
            "GITHUB_TOKEN set" if self.token
            else "no GITHUB_TOKEN, unauthenticated rate limits apply"
        )

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def repo(self, owner: str, name: str) -> dict[str, Any]:
        data = self._get_json(
            f"https://api.github.com/repos/{quote(owner)}/{quote(name)}",
            headers=self._headers(),
        )
        return data if isinstance(data, dict) else {"result": data}

    def commits(
        self, owner: str, name: str, per_page: int = 30
    ) -> list[dict[str, Any]] | dict[str, Any]:
        url = (
            f"https://api.github.com/repos/{quote(owner)}/{quote(name)}"
            f"/commits?per_page={int(per_page)}"
        )
        return self._get_json(url, headers=self._headers())

    def search_repos(
        self, query: str, per_page: int = 30
    ) -> list[dict[str, Any]] | dict[str, Any]:
        url = "https://api.github.com/search/repositories?" + urlencode(
            {"q": query, "per_page": int(per_page)}
        )
        data = self._get_json(url, headers=self._headers())
        if isinstance(data, dict) and "items" in data:
            return data["items"]
        return data

    def tree(
        self, owner: str, name: str, branch: str = "HEAD",
        recursive: bool = True,
    ) -> dict[str, Any]:
        suffix = "?recursive=1" if recursive else ""
        url = (
            f"https://api.github.com/repos/{quote(owner)}/{quote(name)}"
            f"/git/trees/{quote(branch, safe='')}{suffix}"
        )
        data = self._get_json(url, headers=self._headers())
        return data if isinstance(data, dict) else {"result": data}


class ExplorerClient(_BaseClient):
    """Etherscan v2 API, one endpoint for all chains via chainid param."""

    BASE_URL = "https://api.etherscan.io/v2/api"

    def __init__(
        self,
        http: HttpClient,
        chain_id: int = 1,
        api_key: str | None = None,
    ) -> None:
        super().__init__(http)
        self.chain_id = int(chain_id)
        self.api_key = _env("ETHERSCAN_API_KEY", api_key)
        self._configured = bool(self.api_key)
        self._detail = (
            f"Etherscan v2, chainid={self.chain_id}"
            if self.api_key else "ETHERSCAN_API_KEY not set"
        )

    def _call(self, params: dict[str, Any]) -> Any:
        if not self._configured:
            return self._unconfigured()
        query = {"chainid": self.chain_id, "apikey": self.api_key}
        query.update(params)
        data = self._get_json(f"{self.BASE_URL}?{urlencode(query)}")
        if not isinstance(data, dict) or "result" not in data:
            return data
        if str(data.get("status")) == "0":
            return {
                "error": str(data.get("message", "explorer_error")),
                "result": data.get("result"),
            }
        return data["result"]

    def contract_source(self, address: str) -> dict[str, Any]:
        result = self._call({
            "module": "contract", "action": "getsourcecode",
            "address": address,
        })
        if isinstance(result, list) and result:
            return result[0]
        return result if isinstance(result, dict) else {"result": result}

    def abi(self, address: str) -> list[dict[str, Any]] | dict[str, Any]:
        result = self._call({
            "module": "contract", "action": "getabi", "address": address,
        })
        if isinstance(result, str):
            try:
                parsed = json.loads(result)
            except ValueError:
                return {"error": "invalid_abi_json", "result": result[:500]}
            return parsed if isinstance(parsed, list) else {"result": parsed}
        return result

    def txlist(
        self, address: str, page: int = 1, offset: int = 100
    ) -> list[dict[str, Any]] | dict[str, Any]:
        return self._call({
            "module": "account", "action": "txlist", "address": address,
            "page": int(page), "offset": int(offset), "sort": "desc",
        })


class BlockscoutClient(_BaseClient):
    """Blockscout v2 API for a specific instance base URL. No key needed."""

    def __init__(self, http: HttpClient, base_url: str) -> None:
        super().__init__(http)
        self.base_url = base_url.rstrip("/")
        self._detail = f"Blockscout instance {self.base_url}"

    def address_info(self, address: str) -> dict[str, Any]:
        data = self._get_json(
            f"{self.base_url}/api/v2/addresses/{quote(address)}"
        )
        return data if isinstance(data, dict) else {"result": data}

    def contract(self, address: str) -> dict[str, Any]:
        data = self._get_json(
            f"{self.base_url}/api/v2/smart-contracts/{quote(address)}"
        )
        return data if isinstance(data, dict) else {"result": data}


class SourcifyClient(_BaseClient):
    """Sourcify verification lookup and metadata. No key needed."""

    def __init__(self, http: HttpClient) -> None:
        super().__init__(http)
        self._detail = "sourcify.dev public API, no key required"

    def check(self, address: str, chain_id: int = 1) -> dict[str, Any]:
        query = urlencode({"addresses": address, "chainIds": int(chain_id)})
        data = self._get_json(
            f"https://sourcify.dev/server/check-by-addresses?{query}"
        )
        if isinstance(data, list):
            return data[0] if data else {"status": "not_found"}
        return data if isinstance(data, dict) else {"result": data}

    def metadata(self, address: str, chain_id: int = 1) -> dict[str, Any]:
        url = (
            "https://repo.sourcify.dev/contracts/full_match/"
            f"{int(chain_id)}/{quote(address)}/metadata.json"
        )
        data = self._get_json(url)
        if isinstance(data, dict) and data.get("error") == "http_404":
            return {"status": "not_found", "address": address,
                    "chain_id": int(chain_id)}
        return data if isinstance(data, dict) else {"result": data}


class DefiLlamaClient(_BaseClient):
    """DefiLlama public API. No key needed."""

    def __init__(self, http: HttpClient) -> None:
        super().__init__(http)
        self._detail = "api.llama.fi public API, no key required"

    def protocol(self, slug: str) -> dict[str, Any]:
        data = self._get_json(
            f"https://api.llama.fi/protocol/{quote(slug)}"
        )
        return data if isinstance(data, dict) else {"result": data}

    def tvl(self, slug: str) -> dict[str, Any]:
        data = self._get_json(f"https://api.llama.fi/tvl/{quote(slug)}")
        if isinstance(data, (int, float)):
            return {"slug": slug, "tvl": data}
        return data if isinstance(data, dict) else {"slug": slug, "tvl": data}


class ShodanClient(_BaseClient):
    """Shodan host lookup and search. Requires SHODAN_API_KEY."""

    def __init__(self, http: HttpClient, api_key: str | None = None) -> None:
        super().__init__(http)
        self.api_key = _env("SHODAN_API_KEY", api_key)
        self._configured = bool(self.api_key)
        self._detail = (
            "SHODAN_API_KEY set" if self.api_key
            else "SHODAN_API_KEY not set"
        )

    def host(self, ip: str) -> dict[str, Any]:
        if not self._configured:
            return self._unconfigured()
        query = urlencode({"key": self.api_key})
        data = self._get_json(
            f"https://api.shodan.io/shodan/host/{quote(ip)}?{query}"
        )
        return data if isinstance(data, dict) else {"result": data}

    def search(self, query_text: str) -> dict[str, Any]:
        if not self._configured:
            return self._unconfigured()
        query = urlencode({"key": self.api_key, "query": query_text})
        data = self._get_json(f"https://api.shodan.io/shodan/host/search?{query}")
        return data if isinstance(data, dict) else {"result": data}


class CensysClient(_BaseClient):
    """Censys Search v2 hosts API, basic auth from env credentials."""

    def __init__(
        self,
        http: HttpClient,
        api_id: str | None = None,
        api_secret: str | None = None,
    ) -> None:
        super().__init__(http)
        self.api_id = _env("CENSYS_API_ID", api_id)
        self.api_secret = _env("CENSYS_API_SECRET", api_secret)
        self._configured = bool(self.api_id and self.api_secret)
        self._detail = (
            "CENSYS_API_ID and CENSYS_API_SECRET set" if self._configured
            else "CENSYS_API_ID or CENSYS_API_SECRET not set"
        )

    def _headers(self) -> dict[str, str]:
        raw = f"{self.api_id}:{self.api_secret}".encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(raw).decode()}

    def search_hosts(
        self, query_text: str, per_page: int = 25
    ) -> dict[str, Any]:
        if not self._configured:
            return self._unconfigured()
        query = urlencode({"q": query_text, "per_page": int(per_page)})
        data = self._get_json(
            f"https://search.censys.io/api/v2/hosts/search?{query}",
            headers=self._headers(),
        )
        return data if isinstance(data, dict) else {"result": data}


class SecurityTrailsClient(_BaseClient):
    """SecurityTrails API. Requires SECURITYTRAILS_API_KEY."""

    def __init__(self, http: HttpClient, api_key: str | None = None) -> None:
        super().__init__(http)
        self.api_key = _env("SECURITYTRAILS_API_KEY", api_key)
        self._configured = bool(self.api_key)
        self._detail = (
            "SECURITYTRAILS_API_KEY set" if self.api_key
            else "SECURITYTRAILS_API_KEY not set"
        )

    def _headers(self) -> dict[str, str]:
        return {"APIKEY": self.api_key or "", "Accept": "application/json"}

    def subdomains(
        self, domain: str
    ) -> list[str] | dict[str, Any]:
        if not self._configured:
            return self._unconfigured()
        domain = domain.strip().lower()
        data = self._get_json(
            "https://api.securitytrails.com/v1/domain/"
            f"{quote(domain)}/subdomains",
            headers=self._headers(),
        )
        if isinstance(data, dict) and isinstance(data.get("subdomains"), list):
            return sorted(
                f"{sub}.{domain}" for sub in data["subdomains"] if sub
            )
        return data

    def dns_history(
        self, domain: str, record_type: str = "a"
    ) -> dict[str, Any]:
        if not self._configured:
            return self._unconfigured()
        url = (
            "https://api.securitytrails.com/v1/history/"
            f"{quote(domain.strip().lower())}/dns/{quote(record_type)}"
        )
        data = self._get_json(url, headers=self._headers())
        return data if isinstance(data, dict) else {"result": data}


class SoloditClient(_BaseClient):
    """Solodit findings search.

    The public endpoint shape has changed over time, so parsing is
    defensive: known list locations are normalized to a results list,
    anything else is reported as an error dict with a body excerpt
    rather than guessed at.
    """

    BASE_URL = "https://solodit.xyz/api/findings"

    def __init__(self, http: HttpClient, base_url: str | None = None) -> None:
        super().__init__(http)
        self.base_url = (base_url or self.BASE_URL).rstrip("/")
        self._detail = (
            "solodit.xyz public endpoint, shape may change, "
            "parsing is defensive"
        )

    def search(self, query_text: str) -> dict[str, Any]:
        query = urlencode({"search": query_text})
        data = self._get_json(f"{self.base_url}?{query}")
        if isinstance(data, list):
            return {"results": data, "count": len(data)}
        if isinstance(data, dict):
            for key in ("results", "findings", "data", "items"):
                value = data.get(key)
                if isinstance(value, list):
                    return {"results": value, "count": len(value)}
                if isinstance(value, dict) and isinstance(
                    value.get("findings"), list
                ):
                    findings = value["findings"]
                    return {"results": findings, "count": len(findings)}
            if "error" in data:
                return {"results": [], "count": 0, "error": data["error"],
                        "body": data.get("body", "")}
        return {"results": [], "count": 0, "error": "unexpected_shape"}


class JsonRpcClient(_BaseClient):
    """Minimal Ethereum JSON-RPC client over the shared HttpClient."""

    def __init__(self, http: HttpClient, url: str) -> None:
        super().__init__(http)
        self.url = url
        self._next_id = 1
        self._detail = f"JSON-RPC endpoint {url}"

    def call(self, method: str, params: list[Any]) -> Any:
        request_id = self._next_id
        self._next_id += 1
        response = self.http.post(
            self.url,
            json_body={
                "jsonrpc": "2.0",
                "id": request_id,
                "method": method,
                "params": params,
            },
            scope_exempt=True,
        )
        if response.status >= 400:
            raise RuntimeError(f"rpc http_{response.status} for {method}")
        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError(f"rpc invalid_json for {method}") from exc
        if isinstance(data, dict) and data.get("error"):
            raise RuntimeError(f"rpc error for {method}: {data['error']}")
        if not isinstance(data, dict) or "result" not in data:
            raise RuntimeError(f"rpc unexpected response for {method}")
        return data["result"]

    def eth_get_storage_at(
        self, address: str, slot: str | int, block: str = "latest"
    ) -> str:
        slot_hex = hex(slot) if isinstance(slot, int) else slot
        return str(self.call("eth_getStorageAt", [address, slot_hex, block]))

    def eth_call(
        self, to: str, data: str, block: str = "latest"
    ) -> str:
        return str(self.call("eth_call", [{"to": to, "data": data}, block]))

    def eth_get_code(self, address: str, block: str = "latest") -> str:
        return str(self.call("eth_getCode", [address, block]))

    def block_number(self) -> int:
        return int(str(self.call("eth_blockNumber", [])), 16)


def _slot_address(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip().lower()
    if text in ("0x", "0x0"):
        return None
    if text.startswith("0x"):
        text = text[2:]
    text = text.rjust(64, "0")
    address = "0x" + text[-40:]
    return None if address == ZERO_ADDRESS else address


def detect_proxy(rpc: JsonRpcClient, address: str) -> dict[str, Any]:
    """Check standard proxy storage slots via eth_getStorageAt.

    Returns a dict with is_proxy, proxy_type (eip1967, beacon, eip1822,
    or None), implementation, admin, and beacon addresses when present.
    """
    impl = _slot_address(rpc.eth_get_storage_at(address, EIP1967_IMPL_SLOT))
    admin = _slot_address(rpc.eth_get_storage_at(address, EIP1967_ADMIN_SLOT))
    beacon = _slot_address(
        rpc.eth_get_storage_at(address, EIP1967_BEACON_SLOT)
    )
    proxiable = _slot_address(
        rpc.eth_get_storage_at(address, EIP1822_PROXIABLE_SLOT)
    )
    if impl:
        proxy_type: str | None = "eip1967"
        implementation: str | None = impl
    elif beacon:
        proxy_type = "beacon"
        implementation = None
    elif proxiable:
        proxy_type = "eip1822"
        implementation = proxiable
    else:
        proxy_type = None
        implementation = None
    return {
        "address": address.lower(),
        "is_proxy": proxy_type is not None,
        "proxy_type": proxy_type,
        "implementation": implementation,
        "admin": admin,
        "beacon": beacon,
        "slots": {
            "eip1967_implementation": impl,
            "eip1967_admin": admin,
            "eip1967_beacon": beacon,
            "eip1822_proxiable": proxiable,
        },
    }


class DecompilerClient(_BaseClient):
    """Decompiler adapter, honest about being unconfigured.

    There is no bundled decompiler. When DEDAUB_API_URL is set, bytecode
    is POSTed there as JSON with an optional bearer key from
    DEDAUB_API_KEY. When it is not set, decompile returns an unavailable
    status dict. Use extract_selectors for local bytecode triage.
    """

    def __init__(
        self,
        http: HttpClient,
        api_key: str | None = None,
        api_url: str | None = None,
    ) -> None:
        super().__init__(http)
        self.api_key = _env("DEDAUB_API_KEY", api_key)
        self.api_url = _env("DEDAUB_API_URL", api_url)
        self._configured = bool(self.api_url)
        self._detail = (
            f"decompiler endpoint {self.api_url}" if self.api_url
            else "DEDAUB_API_URL not set, no decompiler available"
        )

    def decompile(self, bytecode: str) -> dict[str, Any]:
        if not self._configured:
            return {
                "configured": False,
                "available": False,
                "detail": self._detail,
                "error": "unavailable",
                "selectors": extract_selectors(bytecode),
            }
        headers = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = self._post_json(
            self.api_url or "", {"bytecode": bytecode}, headers=headers
        )
        return data if isinstance(data, dict) else {"result": data}


def extract_selectors(bytecode_hex: str) -> list[str]:
    """Extract PUSH4 immediates from bytecode, in first-seen order.

    A linear opcode walk, so PUSH data is skipped correctly. Selectors
    in a dispatcher are PUSH4 immediates, but other PUSH4 constants also
    appear, so treat the result as candidates, not a proven ABI.
    """
    text = bytecode_hex.strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if len(text) % 2:
        text = "0" + text
    try:
        code = bytes.fromhex(text) if text else b""
    except ValueError:
        return []
    selectors: list[str] = []
    seen: set[str] = set()
    i = 0
    while i < len(code):
        opcode = code[i]
        if 0x60 <= opcode <= 0x7F:  # PUSH1 to PUSH32
            width = opcode - 0x5F
            if opcode == 0x63 and i + 4 < len(code) + 1 and i + 5 <= len(code):
                selector = "0x" + code[i + 1:i + 5].hex()
                if selector not in seen:
                    seen.add(selector)
                    selectors.append(selector)
            i += 1 + width
        else:
            i += 1
    return selectors


# Known Safe (Gnosis Safe) mastercopy and factory style markers are too
# deployment-specific to hardcode. Classification below uses only code
# presence and selector heuristics, and says so in its reasons.
_SAFE_SELECTORS = {
    "0xe75235b8": "getThreshold()",
    "0xa0e67e2b": "getOwners()",
    "0x6a761202": "execTransaction(...)",
}
_TIMELOCK_SELECTORS = {
    "0xf27a0c92": "getMinDelay()",
}


def classify_admin(
    address: str,
    code_hex: str | None = None,
    owner_calls: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Heuristic admin classification: eoa, multisig, timelock, contract.

    Inputs are whatever the caller already fetched: the address, its
    eth_getCode result, and optional decoded owner style call results
    (for example {"getThreshold": 3, "getOwners": [...]}). This is a
    heuristic, not proof. Reasons list exactly what fired.
    """
    reasons: list[str] = []
    code = (code_hex or "").strip().lower()
    has_code = code not in ("", "0x", "0x0")
    calls = owner_calls or {}
    if not has_code and code_hex is not None:
        reasons.append("no contract code at address")
        return {
            "address": address.lower(),
            "classification": "eoa",
            "confidence": 0.9,
            "reasons": reasons,
        }
    selectors = set(extract_selectors(code)) if has_code else set()
    threshold = calls.get("getThreshold", calls.get("threshold"))
    owners = calls.get("getOwners", calls.get("owners"))
    if isinstance(threshold, int) and threshold > 1:
        reasons.append(f"getThreshold returned {threshold}")
    if isinstance(owners, list) and len(owners) > 1:
        reasons.append(f"getOwners returned {len(owners)} owners")
    safe_hits = selectors & set(_SAFE_SELECTORS)
    if safe_hits:
        reasons.append(
            "Safe style selectors present: "
            + ", ".join(sorted(_SAFE_SELECTORS[s] for s in safe_hits))
        )
    if reasons and (threshold or owners or len(safe_hits) >= 2):
        return {
            "address": address.lower(),
            "classification": "multisig",
            "confidence": 0.75 if safe_hits else 0.6,
            "reasons": reasons,
        }
    timelock_hits = selectors & set(_TIMELOCK_SELECTORS)
    min_delay = calls.get("getMinDelay", calls.get("minDelay"))
    if timelock_hits or isinstance(min_delay, int):
        if timelock_hits:
            reasons.append(
                "timelock style selectors present: "
                + ", ".join(sorted(_TIMELOCK_SELECTORS[s] for s in timelock_hits))
            )
        if isinstance(min_delay, int):
            reasons.append(f"getMinDelay returned {min_delay}")
        return {
            "address": address.lower(),
            "classification": "timelock",
            "confidence": 0.7,
            "reasons": reasons,
        }
    if has_code:
        reasons.append("contract code present, no multisig or timelock markers")
        return {
            "address": address.lower(),
            "classification": "contract",
            "confidence": 0.5,
            "reasons": reasons,
        }
    reasons.append("no code or call data supplied, cannot classify")
    return {
        "address": address.lower(),
        "classification": "unknown",
        "confidence": 0.0,
        "reasons": reasons,
    }
