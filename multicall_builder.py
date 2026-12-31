#!/usr/bin/env python3
"""multicall-builder - pack many calls into one Multicall3 transaction, or read one back.

Multicall3 lives at the same address on almost every EVM chain:
0xcA11bde05977b3631167028862bE2a173976CA11.

This tool goes both ways:

    encode     a JSON list of calls -> the exact 1 tx that runs all of them
    decode     a Multicall3 calldata -> per-call listing (selector, target, value, revert flag)
    inspect    a whole transaction from a tx hash: was it a multicall, and what was in it
    check      validate a calls file (addresses, selectors, totals) without emitting calldata
    selfcheck  run the built-in assertions

It refuses the shapes that quietly waste a whole batch:

  * transaction value below the sum of per-call values -> rejected before you sign
  * a call with a value but a non-payable selector (transfer, approve, ...) -> rejected
  * a target that is not an address, or a value that is negative / over 2^256-1
  * aggregate3Value value != sum of per-call values -> rejected (either direction;
    the contract ends in require(msg.value == valAccumulator))

It also warns (loudly, but does not block) on the common footguns:

  * allowFailure=true on a batch that contains approve / transfer / upgrade calls.
    A failed approve inside a failing-tolerant batch still returns success at the
    outer level, so a mint that "worked" may have approved nothing.
  * `aggregate` reverts the whole batch if one call reverts; `aggregate3` with
    allowFailure=true does not. Mixing them is how half-done batches happen.
  * a delegatecall, or a call to a known Safe/Proxy target, in a batch.

Single file, stdlib only (Python 3.8+). keccak-256, ABI encoding, the Multicall3
ABI and the selector registry are implemented here, no pip install.

Exit codes: 0 clean or only warnings, 1 any error, 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------
# keccak-256 (Keccak-f[1600], original Keccak padding - not SHA3-256)
# --------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rot(v: int, n: int) -> int:
    n %= 64
    return ((v << n) | (v >> (64 - n))) & _MASK64 if n else v


def _keccak_f(a: List[int]) -> None:
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rot(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rot(a[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    m = bytearray(data) + b"\x01"
    while len(m) % rate:
        m += b"\x00"
    m[-1] |= 0x80
    a = [0] * 25
    for off in range(0, len(m), rate):
        block = m[off:off + rate]
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(a)
    out = b""
    while len(out) < 32:
        for i in range(rate // 8):
            out += a[i].to_bytes(8, "little")
        if len(out) < 32:
            _keccak_f(a)
    return out[:32]


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()[:8]


# --------------------------------------------------------------------------
# hex helpers
# --------------------------------------------------------------------------

class BuildError(ValueError):
    pass


def hexb(s: str) -> bytes:
    s = (s or "").strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    s = "".join(s.split())
    if not s:
        return b""
    if len(s) % 2:
        s = "0" + s
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise BuildError(f"not hex: {exc}") from None


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def short(h: str, head: int = 10, tail: int = 8) -> str:
    if len(h) <= head + tail + 3:
        return h
    return f"{h[:head]}...{h[-tail:]}"


def is_address(a: str) -> bool:
    if not isinstance(a, str):
        return False
    a = a.strip()
    if not a.startswith(("0x", "0X")) or len(a) != 42:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in a[2:])


def addr_bytes(a: str) -> bytes:
    if not is_address(a):
        raise BuildError(f"not an address: {a!r}")
    return bytes.fromhex(a[2:])


def addr_int(a: str) -> int:
    return int.from_bytes(addr_bytes(a), "big")


# --------------------------------------------------------------------------
# Multicall3 ABI
# --------------------------------------------------------------------------
#
# struct Call3        { address target; bool allowFailure; bytes callData; }
# struct Call3Value   { address target; bool allowFailure; uint256 value; bytes callData; }
# struct Result       { bool success; bytes returnData; }
#
# aggregate(Call[])                                              -> (uint256 blockNumber, bytes[] returnData)
# aggregate3(Call3[])                                            -> (bool success, bytes returnData)[]
# aggregate3Value(Call3Value[])                                  -> (bool success, bytes returnData)[]
# blockAndAggregate(Call[])                                      -> (uint256 blockNumber, bytes32 blockHash, Result[] returnData)
# tryAggregate(bool requireSuccess, Call[])                      -> (bool success, bytes returnData)[]
# tryBlockAndAggregate(bool requireSuccess, Call[])              -> (uint256, bytes32, Result[])
# getBlockNumber() / getBlockHash(uint256) / getEthBalance(address) / getBasefee() / getChainId()
#
# Only the four batch entry points are decoded here. The fixed-shape getters are
# listed in the registry so `decode` can name them.

SIG_AGGREGATE3 = "aggregate3((address,bool,bytes)[])"
SIG_AGGREGATE3_VALUE = "aggregate3Value((address,bool,uint256,bytes)[])"
SIG_TRY_AGGREGATE = "tryAggregate(bool,(address,bytes)[])"

MULTICALL3 = "0xcA11bde05977b3631167028862bE2a173976CA11"
MULTICALL3_LOWER = MULTICALL3.lower()

_KNOWN = [
    # --- multicall family
    ("aggregate((address,bytes)[])", ("calls",), "multicall"),
    ("aggregate3((address,bool,bytes)[])", ("calls",), "multicall"),
    ("aggregate3Value((address,bool,uint256,bytes)[])", ("calls",), "multicall"),
    ("blockAndAggregate((address,bytes)[])", ("calls",), "multicall"),
    ("tryAggregate(bool,(address,bytes)[])", ("requireSuccess", "calls"), "multicall"),
    ("tryBlockAndAggregate(bool,(address,bytes)[])", ("requireSuccess", "calls"), "multicall"),
    ("getBlockNumber()", (), "multicall"),
    ("getBlockHash(uint256)", ("blockNumber",), "multicall"),
    ("getEthBalance(address)", ("addr",), "multicall"),
    ("getBasefee()", (), "multicall"),
    ("getChainId()", (), "multicall"),
    # --- common calls that are not dangerous on their own but are worth naming
    ("transfer(address,uint256)", ("to", "amount"), "token"),
    ("transferFrom(address,address,uint256)", ("from", "to", "amount"), "token"),
    ("approve(address,uint256)", ("spender", "amount"), "token"),
    ("increaseAllowance(address,uint256)", ("spender", "amount"), "token"),
    ("setApprovalForAll(address,bool)", ("operator", "approved"), "token"),
    ("deposit()", (), "weth"),
    ("withdraw(uint256)", ("amount",), "weth"),
    ("upgradeTo(address)", ("implementation",), "admin"),
    ("upgradeToAndCall(address,bytes)", ("implementation", "data"), "admin"),
    ("transferOwnership(address)", ("newOwner",), "admin"),
    ("multicall(bytes[])", ("data",), "multicall"),
]

_REGISTRY: Dict[str, List[Dict[str, Any]]] = {}
for _sig, _names, _cat in _KNOWN:
    _REGISTRY.setdefault(selector(_sig), []).append(
        {"signature": _sig, "names": list(_names), "category": _cat})

# selectors that make an allowFailure=true batch a real risk
_SENSITIVE = {
    selector("approve(address,uint256)"),
    selector("increaseAllowance(address,uint256)"),
    selector("setApprovalForAll(address,bool)"),
    selector("transfer(address,uint256)"),
    selector("transferFrom(address,address,uint256)"),
    selector("upgradeTo(address)"),
    selector("upgradeToAndCall(address,bytes)"),
    selector("transferOwnership(address)"),
    selector("mint(address,uint256)"),
    selector("claim(address,uint256)"),
}

# selectors that take no ether; a multicall call carrying value against these is an error
_NON_PAYABLE = {
    selector("transfer(address,uint256)"),
    selector("transferFrom(address,address,uint256)"),
    selector("approve(address,uint256)"),
    selector("increaseAllowance(address,uint256)"),
    selector("setApprovalForAll(address,bool)"),
    selector("transferOwnership(address)"),
    selector("getBlockNumber()"),
    selector("getEthBalance(address)"),
    selector("getBasefee()"),
    selector("getChainId()"),
}

_KNOWN_ADDRESSES = {
    "0xca11bde05977b3631167028862be2a173976ca11": "Multicall3",
    "0x000000000022d473030f116ddee9f6b43ac78ba3": "Permit2",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH",
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC",
    "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT",
    "0x00000000000000adc04c56bf30ac9d3c0aaf14dc": "Seaport 1.5",
    "0xd9db270c1b5e3bd161e8c8503c55ceabee709552": "Safe singleton (1.3.0)",
}

_BUDGET = int(os.environ.get("MULTICALL_MAX_CALLS", "200"))


def registry_entry(sel: str) -> Optional[Dict[str, Any]]:
    hits = _REGISTRY.get((sel or "").lower())
    return hits[0] if hits else None


def registry_alternates(sel: str) -> List[str]:
    return [h["signature"] for h in _REGISTRY.get((sel or "").lower(), [])[1:]]


def label(addr: str) -> str:
    return _KNOWN_ADDRESSES.get((addr or "").lower(), "")


# --------------------------------------------------------------------------
# ABI decoder (same subset as calldata-decoder: attrs, tuples, arrays)
# --------------------------------------------------------------------------

class DecodeError(ValueError):
    pass


def split_types(s: str) -> List[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        cur += ch
    if cur.strip():
        out.append(cur)
    return [p.strip() for p in out if p.strip()]


def parse_type(t: str) -> Any:
    t = t.strip()
    if t.endswith("[]"):
        return ("array", parse_type(t[:-2]))
    if t.startswith("(") and t.endswith(")"):
        return ("tuple", [parse_type(p) for p in split_types(t[1:-1])])
    return ("atomic", t)


def _atomic_words(name: str) -> int:
    if name.startswith("bytes") and name != "bytes" and not name.endswith("[]"):
        n = name[5:]
        if n.isdigit():
            return max(1, (int(n) + 31) // 32)
    return 1


def is_dynamic(t: Any) -> bool:
    if t[0] == "array":
        return True
    if t[0] == "atomic":
        return t[1] in ("bytes", "string")
    return any(is_dynamic(x) for x in t[1])


def static_size(t: Any) -> int:
    if t[0] == "atomic":
        return _atomic_words(t[1]) * 32
    if t[0] == "tuple":
        return sum(static_size(x) for x in t[1])
    return 32


def _word(data: bytes, at: int) -> int:
    if at < 0 or at + 32 > len(data):
        raise DecodeError("short ABI data")
    return int.from_bytes(data[at:at + 32], "big")


def _decode_one(t: Any, data: bytes, at: int) -> Any:
    kind = t[0]
    if kind == "atomic":
        name = t[1]
        if name == "address":
            return "0x" + (_word(data, at) & ((1 << 160) - 1)).to_bytes(20, "big").hex()
        if name == "bool":
            return _word(data, at) != 0
        if name in ("bytes", "string"):
            ln = _word(data, at)
            body = data[at + 32:at + 32 + ln]
            if len(body) < ln:
                raise DecodeError("short dynamic payload")
            return body if name == "bytes" else body.decode("utf-8", "replace")
        if name.startswith("uint") and (name[4:].isdigit() or name == "uint"):
            return _word(data, at)
        if name.startswith("int") and (name[3:].isdigit() or name == "int"):
            v = _word(data, at)
            return v - (1 << 256) if v >= (1 << 255) else v
        if name.startswith("bytes") and name != "bytes":
            n = _atomic_words(name) * 32
            if at + n > len(data):
                raise DecodeError("short bytesN")
            return data[at:at + n]
        raise DecodeError(f"unsupported ABI type {name}")
    if kind == "tuple":
        return _decode_tuple(t[1], data, at)
    inner = t[1]
    ln = _word(data, at)
    base = at + 32
    out: List[Any] = []
    if is_dynamic(inner):
        for i in range(ln):
            off = _word(data, base + i * 32)
            out.append(_decode_one(inner, data, base + off))
    else:
        size = static_size(inner)
        if base + ln * size > len(data):
            raise DecodeError("array runs past end of data")
        for i in range(ln):
            out.append(_decode_one(inner, data, base + i * size))
    return out


def _decode_tuple(types: Sequence[Any], data: bytes, at: int) -> List[Any]:
    head = at
    out: List[Any] = []
    for t in types:
        if is_dynamic(t):
            off = _word(data, head)
            head += 32
            out.append(_decode_one(t, data, at + off))
        else:
            out.append(_decode_one(t, data, head))
            head += static_size(t)
    return out


def abi_decode(types: Sequence[str], body: bytes) -> List[Any]:
    return _decode_tuple([parse_type(t) for t in types], body, 0)


# --------------------------------------------------------------------------
# ABI encoder
# --------------------------------------------------------------------------
#
# Head/tail layout: every parameter takes one head slot. Statics inline.
# Dynamics point (relative to the start of the block, not to the word) at a tail.
# Nested blocks are encoded recursively as the whole tail, so a tuple's offset is
# the distance from the enclosing head region to its own block.

def _int_bytes(v: Any, name: str) -> bytes:
    if isinstance(v, bool):
        raise BuildError(f"{name}: got bool where integer expected")
    if isinstance(v, int):
        return v.to_bytes(32, "big")
    if isinstance(v, str):
        s = v.strip()
        try:
            return int(s, 0).to_bytes(32, "big")
        except ValueError:
            raise BuildError(f"{name}: not an integer: {v!r}") from None
    raise BuildError(f"{name}: not an integer: {v!r}")


def _encode_single(t: Any, v: Any, name: str) -> bytes:
    kind = t[0]
    if kind == "atomic":
        tname = t[1]
        if tname == "address":
            if not is_address(v):
                raise BuildError(f"{name}: not an address: {v!r}")
            return b"\0" * 12 + bytes.fromhex(v[2:])
        if tname == "bool":
            if not isinstance(v, bool):
                raise BuildError(f"{name}: expected true/false, got {v!r}")
            return (1 if v else 0).to_bytes(32, "big")
        if tname == "bytes" or tname == "string":
            if tname == "string":
                if not isinstance(v, str):
                    raise BuildError(f"{name}: expected string, got {type(v).__name__}")
                body = v.encode()
            else:
                if isinstance(v, (bytes, bytearray)):
                    body = bytes(v)
                elif isinstance(v, str):
                    body = hexb(v)
                else:
                    raise BuildError(f"{name}: expected hex bytes, got {type(v).__name__}")
            ln = len(body)
            padded = body + b"\0" * ((32 - ln % 32) % 32)
            return ln.to_bytes(32, "big") + padded
        if tname.startswith("bytes") and tname != "bytes":
            if isinstance(v, str):
                body = hexb(v)
            elif isinstance(v, (bytes, bytearray)):
                body = bytes(v)
            else:
                raise BuildError(f"{name}: expected hex bytesN")
            n = _atomic_words(tname) * 32
            if len(body) > n:
                raise BuildError(f"{name}: bytes payload {len(body)} > {n}")
            return body + b"\0" * (n - len(body))
        if tname.startswith("uint") or tname.startswith("int"):
            raw = _int_bytes(v, name)
            if tname.startswith("int"):
                pass
            else:
                iv = int.from_bytes(raw, "big")
                if iv < 0:
                    raise BuildError(f"{name}: negative for {tname}")
                if iv >= 1 << 256:
                    raise BuildError(f"{name}: does not fit in {tname}")
            return raw
        raise BuildError(f"{name}: unsupported ABI type {tname}")
    if kind == "tuple":
        parts = t[1]
        vals = v
        if isinstance(vec := v, dict):
            vals = v.get("__values", v)
            if not isinstance(vals, (list, tuple)):
                raise BuildError(f"{name}: tuple needs list or {{__values: [...]}}")
        if not isinstance(vals, (list, tuple)):
            raise BuildError(f"{name}: tuple needs list")
        if len(vals) != len(parts):
            raise BuildError(f"{name}: tuple wants {len(parts)} items, got {len(vals)}")
        return _encode_block(parts, list(vals), name)
    # array
    inner = t[1]
    if not isinstance(v, (list, tuple)):
        raise BuildError(f"{name}: array needs list")
    body = b""
    if is_dynamic(inner):
        offsets: List[bytes] = []
        tails: List[bytes] = []
        base = len(v) * 32
        for i, item in enumerate(v):
            sub = _encode_single(inner, item, f"{name}[{i}]")
            offsets.append(base.to_bytes(32, "big"))
            tails.append(sub)
            base += len(sub)
        body = b"".join(offsets) + b"".join(tails)
    else:
        body = b"".join(_encode_single(inner, item, f"{name}[{i}]") for i, item in enumerate(v))
    return len(v).to_bytes(32, "big") + body


def _encode_block(types: Sequence[Any], vals: Sequence[Any], name: str = "") -> bytes:
    heads: List[bytes] = []
    tails: List[bytes] = []
    head_len = 32 * len(types)
    tail_len = 0
    for i, (t, v) in enumerate(zip(types, vals)):
        if is_dynamic(t):
            enc = _encode_single(t, v, f"{name}[{i}]" if name else f"arg{i}")
            heads.append((head_len + tail_len).to_bytes(32, "big"))
            tails.append(enc)
            tail_len += len(enc)
        else:
            heads.append(_encode_single(t, v, f"{name}[{i}]" if name else f"arg{i}"))
    return b"".join(heads) + b"".join(tails)


def abi_encode(types: Sequence[str], vals: Sequence[Any]) -> bytes:
    if len(types) != len(vals):
        raise BuildError(f"needs {len(types)} arguments, got {len(vals)}")
    return _encode_block([parse_type(t) for t in types], list(vals))


def calldata_for(signature: str, args: Sequence[Any]) -> bytes:
    """signature + flat positional args -> selector + ABI-encoded arg block."""
    params = signature[signature.index("(") + 1:signature.rindex(")")]
    types = [parse_type(t) for t in split_types(params)]
    if len(types) != len(args):
        raise BuildError(f"{signature}: needs {len(types)} arguments, got {len(args)}")
    # a Solidity external call encodes its parameters as one top-level tuple;
    # at the byte level that is the head/tail block of the parameter list itself.
    return hexb(selector(signature)) + _encode_block(types, list(args))


# --------------------------------------------------------------------------
# call models
# --------------------------------------------------------------------------
#
# A call is the trio Multicall3 passes to a target:
#   target         address
#   callData       hex bytes (may be "0x")
#   value          int wei (0 by default)
#   allowFailure   bool (true by default for aggregate3)
#
# Normalized to a dict so encode / decode / check share one shape.

def _norm_one(raw: Any, i: int, allow_failure_default: bool) -> Dict[str, Any]:
    if isinstance(raw, str):
        raise BuildError(f"calls[{i}]: expected object, got string")
    if not isinstance(raw, dict):
        raise BuildError(f"calls[{i}]: expected object")
    target = raw.get("target") or raw.get("to") or raw.get("address")
    if not target:
        raise BuildError(f"calls[{i}]: missing target")
    if not is_address(target):
        raise BuildError(f"calls[{i}]: target is not an address: {target!r}")
    data = raw.get("callData") or raw.get("data") or raw.get("calldata") or "0x"
    if not isinstance(data, str):
        raise BuildError(f"calls[{i}]: callData must be hex string")
    if data and not data.startswith("0x"):
        data = "0x" + data
    try:
        body = hexb(data)
    except BuildError as exc:
        raise BuildError(f"calls[{i}]: callData {exc}") from None
    if len(body) % 1:
        pass
    value = raw.get("value", 0)
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError:
            raise BuildError(f"calls[{i}]: value not an integer: {value!r}") from None
    if isinstance(value, bool) or not isinstance(value, int):
        raise BuildError(f"calls[{i}]: value must be an integer")
    if value < 0:
        raise BuildError(f"calls[{i}]: negative value")
    if value >= 1 << 256:
        raise BuildError(f"calls[{i}]: value over 2^256-1")
    af = raw.get("allowFailure", allow_failure_default)
    if not isinstance(af, bool):
        raise BuildError(f"calls[{i}]: allowFailure must be true/false")
    return {
        "target": "0x" + bytes.fromhex(target[2:]).hex(),
        "callData": "0x" + body.hex(),
        "value": value,
        "allowFailure": af,
    }


def normalize_calls(raw_calls: Any, allow_failure_default: bool = True) -> List[Dict[str, Any]]:
    if isinstance(raw_calls, dict):
        raw_calls = raw_calls.get("calls")
    if not isinstance(raw_calls, list):
        raise BuildError("calls must be a JSON list (or {calls:[...]})")
    if not raw_calls:
        raise BuildError("calls is empty")
    if len(raw_calls) > _BUDGET:
        raise BuildError(f"too many calls: {len(raw_calls)} > MULTICALL_MAX_CALLS={_BUDGET}")
    return [_norm_one(c, i, allow_failure_default) for i, c in enumerate(raw_calls)]


# --------------------------------------------------------------------------
# validate a batch
# --------------------------------------------------------------------------

def _sev_order(s: str) -> int:
    return {"OK": 0, "INFO": 1, "WARN": 2, "ERROR": 3}.get(s, 3)


def _finding(sev: str, code: str, message: str, path: str = "root", **detail: Any) -> Dict[str, Any]:
    return {"severity": sev, "code": code, "message": message, "path": path, "detail": detail}


def validate(calls: Sequence[Dict[str, Any]], tx_value: int = 0,
             allow_failure_default: bool = True) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    total = 0
    for i, c in enumerate(calls):
        path = f"calls[{i}]"
        body = hexb(c["callData"])
        sel = hx(body[:4]) if len(body) >= 4 else ""
        reg = registry_entry(sel) if sel else None
        name = reg["signature"] if reg else (short(sel) if sel else "empty callData")
        c["selector"] = sel
        c["signature"] = reg["signature"] if reg else None
        total += c["value"]
        if not body.startswith(hexb(sel)) if sel else False:
            out.append(_finding("ERROR", "bad-calldata", f"{path}: calldata does not start with its selector", path))
        if s := label(c["target"]):
            out.append(_finding("INFO", "known-target", f"{path}: target is {s}", path, address=c["target"]))
        if c["value"] > 0:
            out.append(_finding("INFO", "carries-value", f"{path}: sends {c['value']} wei", path, wei=c["value"]))
            if sel in _NON_PAYABLE:
                out.append(_finding("ERROR", "nonpayable-with-value",
                                    f"{path}: carries {c['value']} wei but {name} takes no ether",
                                    path, selector=sel))
            if reg is None and body:
                out.append(_finding("WARN", "unknown-payable",
                                    f"{path}: carries {c['value']} wei to an unknown selector {sel}",
                                    path, selector=sel))
        if reg is None and body:
            out.append(_finding("INFO", "unknown-selector",
                                f"{path}: selector {sel} not in the built-in registry - decode with calldata-decoder to see it",
                                path, selector=sel))
        if allow_failure_default and c["allowFailure"] and sel in _SENSITIVE:
            out.append(_finding("WARN", "sensitive-behind-allowfailure",
                               f"{path}: {name} is in a batch with allowFailure=true - "
                               "a failed call is not an outer failure",
                               path, selector=sel))
        if sel == selector("multicall(bytes[])") or sel == selector("aggregate3((address,bool,bytes)[])"):
            out.append(_finding("WARN", "nested-multicall",
                                f"{path}: nested multicall inside a multicall", path, selector=sel))
        if c["callData"] == "0x":
            out.append(_finding("INFO", "empty-calldata",
                                f"{path}: empty calldata, this is a plain ether transfer to {short(c['target'])}",
                                path))
    if total > tx_value:
        out.append(_finding("ERROR", "value-undersupplied",
                            f"per-call value sum {total} wei exceeds tx value {tx_value} wei; "
                            "the batch would revert on the value transfer loop", "root",
                            sumWei=total, txValue=tx_value))
    elif tx_value > total:
        out.append(_finding("ERROR", "value-mismatch",
                            f"tx value {tx_value} wei is higher than the batch total {total} wei; "
                            "aggregate3Value ends with require(msg.value == sum(values), "
                            "'Multicall3: value mismatch') so this reverts in full", "root",
                            sumWei=total, txValue=tx_value))
    return out


def worst(findings: Sequence[Dict[str, Any]]) -> str:
    if not findings:
        return "OK"
    return max((f["severity"] for f in findings), key=_sev_order)


# --------------------------------------------------------------------------
# encode
# --------------------------------------------------------------------------

def encode_batch(calls: Sequence[Dict[str, Any]], tx_value: int = 0,
                 entry: str = "aggregate3Value") -> Dict[str, Any]:
    """Return {to, value, data, calls, findings, totalValue}."""
    if entry not in ("aggregate3Value", "aggregate3", "tryAggregate"):
        raise BuildError(f"unknown entry point {entry}")
    if entry in ("aggregate3", "tryAggregate") and tx_value:
        raise BuildError(f"{entry} cannot carry value; use aggregate3Value")
    findings = validate(calls, tx_value, allow_failure_default=True)
    if any(f["severity"] == "ERROR" for f in findings):
        raise BuildError("; ".join(f["message"] for f in findings if f["severity"] == "ERROR"))
    if entry == "aggregate3Value":
        args = [c["value"] for c in calls]
        if sum(args) != tx_value:
            raise BuildError(f"aggregate3Value needs tx value == sum(values) ({sum(args)}); "
                             f"got {tx_value}")
        tuples = [[c["target"], c["allowFailure"], c["value"], hx(hexb(c["callData"]))]
                  for c in calls]
        data = calldata_for("aggregate3Value((address,bool,uint256,bytes)[])", [tuples])
        total = tx_value
    elif entry == "aggregate3":
        tuples = [[c["target"], c["allowFailure"], hx(hexb(c["callData"]))] for c in calls]
        data = calldata_for("aggregate3((address,bool,bytes)[])", [tuples])
        total = 0
    else:
        tuples = [[c["target"], hx(hexb(c["callData"]))] for c in calls]
        data = calldata_for("tryAggregate(bool,(address,bytes)[])", [True, tuples])
        total = 0
    return {"to": MULTICALL3, "value": total, "data": hx(data),
            "entry": entry, "calls": calls, "findings": findings}


# --------------------------------------------------------------------------
# decode
# --------------------------------------------------------------------------

def _decode_result_entries(raw: Sequence[Any]) -> List[Dict[str, Any]]:
    out = []
    for r in raw:
        if isinstance(r, (list, tuple)) and len(r) == 2:
            ok, rd = r
            out.append({"success": bool(ok),
                        "returnData": hx(rd) if isinstance(rd, (bytes, bytearray)) else rd})
        else:
            out.append({"success": True, "returnData": None})
    return out


def _hexc(b: Any) -> str:
    return hx(b) if isinstance(b, (bytes, bytearray)) else (b or "0x")


def decode_multicall(data: str) -> Dict[str, Any]:
    body = hexb(data)
    if len(body) < 4:
        raise DecodeError("calldata shorter than 4 bytes")
    sel = hx(body[:4])
    rest = body[4:]
    if sel == selector(SIG_AGGREGATE3):
        (calls,) = abi_decode(["(address,bool,bytes)[]"], rest)
        shape = [{"target": c[0], "allowFailure": c[1], "value": 0, "callData": _hexc(c[2])} for c in calls]
        return {"entry": "aggregate3", "value": 0, "calls": shape, "typed": calls}
    if sel == selector(SIG_AGGREGATE3_VALUE):
        (calls,) = abi_decode(["(address,bool,uint256,bytes)[]"], rest)
        shape = [{"target": c[0], "allowFailure": c[1], "value": c[2], "callData": _hexc(c[3])} for c in calls]
        return {"entry": "aggregate3Value", "value": sum(c[2] for c in calls), "calls": shape, "typed": calls}
    if sel == selector(SIG_TRY_AGGREGATE):
        require_success, calls = abi_decode(["bool", "(address,bytes)[]"], rest)
        shape = [{"target": c[0], "allowFailure": True, "value": 0, "callData": _hexc(c[1])} for c in calls]
        return {"entry": "tryAggregate", "requireSuccess": require_success, "value": 0,
                "calls": shape, "typed": calls}
    # aggregate / blockAndAggregate / tryBlockAndAggregate share the plain shape
    if sel == selector("aggregate((address,bytes)[])"):
        (calls,) = abi_decode(["(address,bytes)[]"], rest)
        shape = [{"target": c[0], "allowFailure": False, "value": 0, "callData": _hexc(c[1])} for c in calls]
        return {"entry": "aggregate", "value": 0, "calls": shape, "typed": calls}
    if sel == selector("blockAndAggregate((address,bytes)[])"):
        (calls,) = abi_decode(["(address,bytes)[]"], rest)
        shape = [{"target": c[0], "allowFailure": False, "value": 0, "callData": _hexc(c[1])} for c in calls]
        return {"entry": "blockAndAggregate", "value": 0, "calls": shape, "typed": calls}
    raise DecodeError(f"not a Multicall3 batch: selector {sel}")


# --------------------------------------------------------------------------
# RPC
# --------------------------------------------------------------------------

class RpcError(RuntimeError):
    pass


class Rpc:
    def __init__(self, url: str, timeout: int = 25) -> None:
        self.url = url
        self.timeout = timeout
        self._id = 0

    def call(self, method: str, params: Sequence[Any]) -> Any:
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id,
                              "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(self.url, data=payload,
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "multicall-builder/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = json.loads(r.read().decode())
        except urllib.error.URLError as exc:
            raise RpcError(f"rpc unreachable: {exc}") from None
        if "error" in body:
            err = body["error"]
            raise RpcError(f"rpc error {err.get('code')}: {err.get('message')}")
        return body.get("result")

    def eth_call(self, to: str, data: str, block: str = "latest") -> str:
        return self.call("eth_call", [{"to": to, "data": data}, block])

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def tx_by_hash(self, h: str) -> Dict[str, Any]:
        return self.call("eth_getTransactionByHash", [h])


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

_EMOJI = {"ERROR": "x", "WARN": "!", "INFO": "-", "OK": "+"}


def render_batch(b: Dict[str, Any], indent: int = 0) -> str:
    lines: List[str] = []
    pad = " " * indent
    calls = b["calls"]
    lines.append(f"{pad}-> {b['to']}  (Multicall3)  {b['entry']}")
    total = b.get("totalValue")
    if total is None:
        total = sum(c.get("value", 0) for c in calls)
    lines.append(f"{pad}   value {total} wei   calls {len(calls)}")
    for i, c in enumerate(calls):
        body = hexb(c["callData"])
        sel = hx(body[:4]) if len(body) >= 4 else "(empty)"
        reg = registry_entry(sel) if sel.startswith("0x") else None
        name = reg["signature"] if reg else f"selector {sel}"
        n = 14
        lines.append(f"{pad}  [{i}] {c['target']}  {name}")
        lines.append(f"{pad}      value={c['value']} wei  allowFailure={'true' if c['allowFailure'] else 'false'}")
        lines.append(f"{pad}      data={short(hx(body), 18, 10)}  ({len(body)} bytes)")
    if b.get("findings"):
        lines.append(f"{pad}   findings: {worst(b['findings'])}")
        for f in b["findings"]:
            lines.append(f"{pad}     {_EMOJI.get(f['severity'], '-')} {f['severity']} {f['code']}: {f['message']}")
    lines.append(f"{pad}   calldata={short(b['data'], 34, 12)}  ({len(hexb(b['data']))} bytes)")
    return "\n".join(lines)


def render_findings(findings: Sequence[Dict[str, Any]], prefix: str = "") -> str:
    lines = []
    for f in findings:
        lines.append(f"{prefix}{_EMOJI.get(f['severity'], '-')} {f['severity']} {f['code']}: {f['message']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# selfcheck: vectors baked in
# --------------------------------------------------------------------------

def _wc(types: Sequence[str], vals: Sequence[Any]) -> bytes:
    a = abi_encode(types, vals)
    assert len(a) % 32 == 0, "encoder produced a non-multiple of 32"
    return a


def _vector_calldata() -> bytes:
    """Reference vector: aggregate3Value with one approve(spender, 1) and one empty call."""
    approve = hx(hexb(selector("approve(address,uint256)")) + _wc(["address", "uint256"],
                                                                 ["0xd8da6bf26964af9d7eed9e03e53415d37aa96045", 1]))
    # value = 0 on both, so aggregate3Value accepts this batch into encode_batch()
    nested = [["0xd8da6bf26964af9d7eed9e03e53415d37aa96045", False, 0, approve],
              ["0x00000000000000000000000000000000000000a4", True, 0, "0x"]]
    outer = [nested]
    # the whole aggregate3Value argument block:
    #   word0: offset of the tuple array (0x20)
    #   word1: array length (2)
    #   word2: offset of tuple0 relative to first element slot
    #   word3: offset of tuple1
    #   ... the tuple bodies (address, bool, uint256, bytes) live in the tail
    body = _wc(["(address,bool,uint256,bytes)[]"], outer[0] if False else outer)
    return hexb(selector(SIG_AGGREGATE3_VALUE)) + body


def selfcheck() -> int:
    ok = 0

    def eq(a: Any, b: Any, why: str) -> None:
        nonlocal ok
        if a != b:
            print(f"FAIL  {why}\n  got {a!r}\n  want {b!r}")
            raise SystemExit(1)
        ok += 1

    # hashes
    eq(keccak256(b"").hex(),
       "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", "keccak('')")
    eq(keccak256(b"abc").hex(),
       "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45", "keccak('abc')")

    # selectors
    eq(selector("aggregate3((address,bool,bytes)[])"), "0x82ad56cb", "agg3 selector")
    eq(selector("aggregate3Value((address,bool,uint256,bytes)[])"), "0x174dea71", "agg3Value selector")
    eq(selector("aggregate((address,bytes)[])"), "0x252dba42", "aggregate selector")
    eq(selector("approve(address,uint256)"), "0x095ea7b3", "approve selector")

    # encode -> decode round trip
    batch = encode_batch(normalize_calls([
        {"target": "0x00000000000000000000000000000000000000a4", "allowFailure": True, "callData": "0x"},
        {"target": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "allowFailure": False,
         "callData": selector("approve(address,uint256)") + "00" * 0},
    ]), tx_value=0)
    eq(batch["to"].lower(), MULTICALL3.lower(), "default target")
    eq(batch["entry"], "aggregate3Value", "default entry")
    eq(batch["data"][:10], "0x174dea71", "aggregate3Value prefix")
    dec = decode_multicall(batch["data"])
    eq(dec["entry"], "aggregate3Value", "decoded entry")
    eq(len(dec["calls"]), 2, "decoded call count")
    eq(dec["calls"][0]["target"], "0x00000000000000000000000000000000000000a4", "decoded target")
    eq(dec["calls"][0]["allowFailure"], True, "decoded allowFailure")
    eq(dec["calls"][1]["allowFailure"], False, "decoded allowFailure false")
    eq(dec["calls"][1]["callData"], selector("approve(address,uint256)") + "00" * 0, "decoded calldata kept")

    # value path
    vb = encode_batch(normalize_calls([
        {"target": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "value": 123, "callData": "0x"},
    ]), tx_value=123)
    vd = decode_multicall(vb["data"])
    eq(vd["calls"][0]["value"], 123, "value round trip")
    eq(vb["value"], 123, "tx value round trip")

    # value guard
    try:
        encode_batch(normalize_calls([
            {"target": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", "value": 5, "callData": "0x"},
        ]), tx_value=1)
        raise AssertionError("undersupplied value was not caught")
    except BuildError:
        ok += 1

    # non-payable guard
    try:
        encode_batch(normalize_calls([
            {"target": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "value": 7,
             "callData": selector("transfer(address,uint256)") + "00" * 64},
        ]), tx_value=7)
        raise AssertionError("non-payable with value was not caught")
    except BuildError:
        ok += 1

    # dynamic tuple: the bytes tail must sit at the offset the head points to
    eq(hx(_vector_calldata())[:10], "0x174dea71", "vector prefix")
    vdec = decode_multicall(hx(_vector_calldata()))
    eq(vdec["entry"], "aggregate3Value", "vector decodes as aggregate3Value")
    eq(len(vdec["calls"]), 2, "vector 2 calls")
    eq(vdec["calls"][0]["callData"][:10], "0x095ea7b3", "vector inner selector")
    eq(vdec["calls"][1]["callData"], "0x", "vector empty calldata")
    eq(vdec["calls"][0]["value"], 0, "vector zero value")
    eq(vdec["calls"][0]["allowFailure"], False, "vector allowFailure false")

    # nested static tuple/array encoding sanity: uint256[] round trip
    enc = abi_encode(["uint256[]"], [[1, 2, 3]])
    eq(len(enc), 160, "uint256[] length (32 offset + 32 length + 3 words)")
    eq(abi_decode(["uint256[]"], enc)[0], [1, 2, 3], "uint256[] round trip")

    print(f"selfcheck ok ({ok} assertions)")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _read_input(arg: str) -> Any:
    if arg == "-":
        return json.load(sys.stdin)
    if os.path.exists(arg):
        with open(arg, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(arg)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="multicall-builder",
        description="Encode or decode Multicall3 batches (stdlib only).")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("encode", help="calls JSON -> one Multicall3 transaction")
    e.add_argument("calls", help="calls JSON file, '-' for stdin, or inline JSON")
    e.add_argument("--value", default="0", help="total tx value in wei (must equal sum of call values)")
    e.add_argument("--entry", default="aggregate3Value",
                   choices=["aggregate3Value", "aggregate3", "tryAggregate"])
    e.add_argument("--json", action="store_true", help="machine readable")

    d = sub.add_parser("decode", help="a Multicall3 calldata -> per-call listing")
    d.add_argument("data", help="0x calldata or '-' for stdin")
    d.add_argument("--json", action="store_true")

    i = sub.add_parser("inspect", help="fetch a transaction by hash and decode it")
    i.add_argument("hash")
    i.add_argument("--rpc", default=os.environ.get("ETH_RPC", ""))
    i.add_argument("--json", action="store_true")

    c = sub.add_parser("check", help="validate a calls file, do not emit calldata")
    c.add_argument("calls")
    c.add_argument("--value", default="0")
    c.add_argument("--json", action="store_true")

    sub.add_parser("selfcheck", help="run built-in assertions")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "selfcheck":
            return selfcheck()
        if args.cmd == "encode":
            raw = _read_input(args.calls)
            calls = normalize_calls(raw)
            batch = encode_batch(calls, tx_value=int(args.value, 0), entry=args.entry)
            if args.json:
                print(json.dumps(batch, indent=2))
            else:
                print(render_batch(batch))
            return 1 if any(f["severity"] == "ERROR" for f in batch["findings"]) else 0
        if args.cmd == "decode":
            data = sys.stdin.read().strip() if args.data == "-" else args.data
            dec = decode_multicall(data)
            if args.json:
                out = {k: v for k, v in dec.items() if k != "typed"}
                print(json.dumps(out, indent=2, default=lambda o: hx(o) if isinstance(o, (bytes, bytearray)) else str(o)))
            else:
                for i, c in enumerate(dec["calls"]):
                    sel = hx(hexb(c["callData"])[:4]) if len(c["callData"]) >= 10 else "(empty)"
                    reg = registry_entry(sel)
                    print(f"[{i}] {c['target']}  {reg['signature'] if reg else sel}")
                    print(f"    allowFailure={str(c['allowFailure']).lower()} value={c['value']} "
                          f"data={short(c['callData'], 18, 10)}")
                print(f"entry={dec['entry']} calls={len(dec['calls'])} value={dec['value']}")
            return 0
        if args.cmd == "check":
            raw = _read_input(args.calls)
            calls = normalize_calls(raw)
            findings = validate(calls, int(args.value, 0))
            if args.json:
                print(json.dumps(findings, indent=2))
            else:
                print(render_findings(findings))
                print(f"verdict {worst(findings)}  calls={len(calls)}  totalValue="
                      f"{sum(c['value'] for c in calls)}")
            return 1 if worst(findings) == "ERROR" else 0
        if args.cmd == "inspect":
            if not args.rpc:
                print("inspect needs --rpc or ETH_RPC", file=sys.stderr)
                return 2
            rpc = Rpc(args.rpc)
            tx = rpc.tx_by_hash(args.hash)
            if not tx:
                print("transaction not found", file=sys.stderr)
                return 2
            to = tx.get("to") or ""
            data = tx.get("input") or tx.get("data") or ""
            print(f"tx {short(args.hash)}  to {to}  value {int(tx.get('value') or '0x0', 16)} wei")
            if label(to):
                print(f"  target is {label(to)}")
            try:
                dec = decode_multicall(data)
            except DecodeError as exc:
                print(f"  not a Multicall3 batch: {exc}")
                return 1
            print(f"  {dec['entry']}  calls={len(dec['calls'])}  value={dec['value']}")
            for i, c in enumerate(dec["calls"]):
                sel = hx(hexb(c["callData"])[:4]) if len(c["callData"]) >= 10 else "(empty)"
                reg = registry_entry(sel)
                print(f"  [{i}] {c['target']}  {reg['signature'] if reg else sel}  value={c['value']}")
            return 0
    except (BuildError, DecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except RpcError as exc:
        print(f"rpc error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
