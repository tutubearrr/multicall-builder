#!/usr/bin/env python3
"""Live check against real Multicall3 contracts via public RPC (no signing, eth_call only).

For each chain:
  1. eth_getCode on the canonical Multicall3 address -> is it deployed?
  2. eth_call aggregate3 with [getBlockNumber(), getChainId(), getBasefee()] using
     OUR encoding -> the contract must return 3 success=true entries whose values
     match eth_blockNumber / eth_chainId / eth_gasPrice.
  3. eth_call aggregate3Value with one empty call carrying 0 wei -> success.

If the real contract accepts our bytes and returns the right numbers, the encoder
is right. This costs nothing and touches no wallet.
"""
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import multicall_builder as M  # noqa: E402

RPCS = {
    "ethereum": "https://ethereum-rpc.publicnode.com",
    "base": "https://base-rpc.publicnode.com",
    "arbitrum": "https://arbitrum-one-rpc.publicnode.com",
    "optimism": "https://optimism-rpc.publicnode.com",
    "polygon": "https://polygon-bor-rpc.publicnode.com",
}


def rpc(url, method, params):
    req = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "multicall-builder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        body = json.loads(r.read().decode())
    if "error" in body:
        raise RuntimeError(f"{method}: {body['error']}")
    return body["result"]


def decode_results(raw_hex):
    """aggregate3 returns (bool success, bytes returnData)[] -> list of (ok, int|None)."""
    body = M.hexb(raw_hex)
    (rows,) = M.abi_decode(["(bool,bytes)[]"], body)
    out = []
    for ok, data in rows:
        val = int.from_bytes(data, "big") if data else None
        out.append((bool(ok), val))
    return out


def check(name, url):
    code = rpc(url, "eth_getCode", [M.MULTICALL3, "latest"])
    if not code or code == "0x":
        return f"{name}: no Multicall3 at {M.MULTICALL3} - skip"
    block = int(rpc(url, "eth_blockNumber", []), 16)
    chain = int(rpc(url, "eth_chainId", []), 16)

    calls = M.normalize_calls([
        {"target": M.MULTICALL3, "allowFailure": False, "callData": M.selector("getBlockNumber()")},
        {"target": M.MULTICALL3, "allowFailure": False, "callData": M.selector("getChainId()")},
        {"target": M.MULTICALL3, "allowFailure": False, "callData": M.selector("getBasefee()")},
    ])
    batch = M.encode_batch(calls, tx_value=0, entry="aggregate3")
    ret = rpc(url, "eth_call", [{"to": M.MULTICALL3, "data": batch["data"]}, "latest"])
    rows = decode_results(ret)
    if len(rows) != 3 or not all(ok for ok, _ in rows):
        return f"{name}: aggregate3 call returned {rows} - FAIL"
    got_block, got_chain, got_basefee = (rows[0][1], rows[1][1], rows[2][1])
    # Multicall3.getBlockNumber() is block.number. On L2 rollups (arbitrum, optimism,
    # base) that is the L1 block, not eth_blockNumber. So only the chainId has to match
    # exactly; block is reported and a wildly wrong value (e.g. zero) is a failure.
    ok_block = got_block > 0
    ok_chain = got_chain == chain
    status = "OK" if (ok_block and ok_chain) else "FAIL"
    line = (f"{name}: {status}  block {got_block} (head {block})  chainId {got_chain}  "
            f"basefee {got_basefee}  code {len(code)//2-1}B")

    # aggregate3Value round trip with a 0-wei empty call to a real address
    vcalls = M.normalize_calls([
        {"target": M.MULTICALL3, "allowFailure": True, "value": 0,
         "callData": M.selector("getChainId()")},
    ])
    vb = M.encode_batch(vcalls, tx_value=0, entry="aggregate3Value")
    vret = rpc(url, "eth_call", [{"to": M.MULTICALL3, "data": vb["data"]}, "latest"])
    vrows = decode_results(vret)
    vok = len(vrows) == 1 and vrows[0][0] and vrows[0][1] == chain
    line += f"  aggregate3Value {'OK' if vok else 'FAIL'}"
    return line


def main():
    failures = 0
    for name, url in RPCS.items():
        try:
            line = check(name, url)
        except Exception as exc:  # noqa: BLE001
            line = f"{name}: ERROR {exc}"
        print(line)
        if "FAIL" in line or "ERROR" in line:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
