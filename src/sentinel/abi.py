"""ABI parsing and function enumeration.

Note: function selectors require Keccak-256, which the Python standard
library does not provide (hashlib.sha3_256 is NIST SHA-3, a different
function). Selectors are therefore deliberately not emitted rather than
computed incorrectly.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

_PRIVILEGED_HINTS = ("set", "upgrade", "pause", "unpause", "mint", "burn",
                     "withdraw", "sweep", "rescue", "admin", "owner",
                     "initialize", "grant", "revoke", "transferownership")


@dataclass
class AbiFunction:
    name: str
    signature: str
    state_mutability: str
    inputs: list[dict[str, Any]] = field(default_factory=list)
    outputs: list[dict[str, Any]] = field(default_factory=list)
    privileged_hint: bool = False

    @property
    def is_write(self) -> bool:
        return self.state_mutability not in ("view", "pure")

    @property
    def is_payable(self) -> bool:
        return self.state_mutability == "payable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "signature": self.signature,
            "state_mutability": self.state_mutability,
            "inputs": self.inputs, "outputs": self.outputs,
            "privileged_hint": self.privileged_hint,
            "is_write": self.is_write, "is_payable": self.is_payable,
        }


def _canonical_type(param: dict[str, Any]) -> str:
    t = str(param.get("type", ""))
    if t.startswith("tuple"):
        inner = ",".join(_canonical_type(c) for c in param.get("components", []))
        return f"({inner}){t[len('tuple'):]}"
    return t


def parse_abi(data: Any) -> list[AbiFunction]:
    """Accept an ABI list, or a dict with an ``abi`` key (compiler output)."""
    if isinstance(data, str):
        data = json.loads(data)
    if isinstance(data, dict):
        data = data.get("abi")
    if not isinstance(data, list):
        raise ValueError("ABI must be a list or an object with an 'abi' list")

    functions: list[AbiFunction] = []
    for entry in data:
        if not isinstance(entry, dict) or entry.get("type") != "function":
            continue
        name = str(entry.get("name", ""))
        inputs = entry.get("inputs") or []
        signature = f"{name}({','.join(_canonical_type(i) for i in inputs)})"
        mutability = entry.get("stateMutability") or (
            "view" if entry.get("constant") else
            "payable" if entry.get("payable") else "nonpayable"
        )
        functions.append(AbiFunction(
            name=name, signature=signature, state_mutability=str(mutability),
            inputs=list(inputs), outputs=list(entry.get("outputs") or []),
            privileged_hint=name.lower().startswith(_PRIVILEGED_HINTS),
        ))
    return functions
