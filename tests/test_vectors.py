#!/usr/bin/env python3
"""Re-check tests/vectors.json against the encoder. Stdlib only."""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import multicall_builder as M


def main() -> int:
    vecs = json.load(open(os.path.join(HERE, "vectors.json")))
    bad = 0
    for v in vecs:
        calls = M.normalize_calls(v["calls"])
        got = M.encode_batch(calls, tx_value=int(v["txValue"]), entry=v["entry"])["data"]
        ok = got == v["data"]
        print(f"{v['entry']:<16} {len(v['calls'])} call(s)  {'ok' if ok else 'MISMATCH'}")
        if not ok:
            bad += 1
            print("  expected", v["data"])
            print("  got     ", got)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
