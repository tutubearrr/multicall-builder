# multicall-builder

Pack many EVM calls into one Multicall3 transaction, or read a batch back out.
Python stdlib only, no dependencies, one file. ABI encoder/decoder and keccak256
are implemented in-tree so the tool runs anywhere a Python 3 interpreter exists.

Multicall3 is at the same address on most chains:

```
0xcA11bde05977b3631167028862bE2a173976CA11
```

## Commands

```
multicall_builder.py encode   calls.json   # calls JSON -> {to, value, data}
multicall_builder.py decode   0x82ad56cb.. # calldata -> per-call listing
multicall_builder.py inspect  0xhash       # fetch tx by hash, decode, check
multicall_builder.py check    calls.json   # validate only, no calldata
multicall_builder.py selfcheck             # built-in assertions
```

`encode` takes a JSON file, `-` for stdin, or an inline JSON string. Output is
human text by default, `--json` for machine readable.

## Input format

```json
{
  "calls": [
    {
      "target": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
      "allowFailure": false,
      "callData": "0x095ea7b3..."
    },
    {
      "target": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
      "allowFailure": true,
      "value": "1000000000000000",
      "callData": "0xd0e30db0"
    }
  ]
}
```

`target` and `callData` are required. `allowFailure` defaults to true, `value`
defaults to 0. `value` accepts a decimal string, a number, or `0x` hex. Extra
keys are ignored.

## Which entry point

| entry | per-call value | failure handling |
|---|---|---|
| `aggregate3Value` | yes, must sum to tx value | `allowFailure` per call |
| `aggregate3` | no, tx value must be 0 | `allowFailure` per call |
| `tryAggregate(bool, ...)` | no | one global `requireSuccess` flag |

`aggregate3Value` is picked automatically when any call carries value or
`--value` is nonzero. Otherwise `aggregate3`. `tryAggregate` needs `--entry
tryAggregate` explicitly because its boolean is a single switch for the whole
batch, not a per-call flag.

`--value` is the total wei sent with the transaction. It must equal the sum of
the per-call values exactly. The contract ends with
`require(msg.value == valAccumulator, "Multicall3: value mismatch")`, so a
mismatch in either direction reverts the whole batch.

## Checks

`check` (and `encode`, which runs the same checks) reports:

- `value-mismatch` ERROR - tx value differs from the sum of per-call values
- `nonpayable-with-value` ERROR - ether attached to a selector that takes none
- `unknown-payable` WARN - ether sent to an unknown selector
- `sensitive-behind-allowfailure` WARN - `approve`/`transfer`/`upgradeTo` in a
  batch where a failure does not revert the outer transaction
- `empty-calldata` INFO - plain ether transfer, no selector
- `known-target` INFO - target matches a known contract address

Exit code is 1 when any ERROR is present, 0 otherwise. WARN does not fail.

## Decoding

`decode` recognises the Multicall3 entry selectors and prints each call with its
target label, selector, and a signature when the selector is in the built-in
registry (multicall family, ERC20 transfer/approve, WETH deposit/withdraw,
ownership/admin, Seaport, Permit2 addresses).

`inspect <txhash> --rpc <url>` fetches the transaction and runs the same decode
plus the checks. It refuses non-Multicall3 targets.

## Verified

- `selfcheck` - 28 assertions covering the encoder, decoder, and guards.
- `tests/crosscheck_viem.js` - byte-for-byte match against viem
  `encodeFunctionData` for `aggregate3Value`, `aggregate3`, and `tryAggregate`,
  plus a decode round trip. Requires `viem` installed (`npm i viem`).
- `tests/live_check.py` - `eth_call` against the real Multicall3 contract on
  Ethereum, Base, Arbitrum, Optimism, Polygon. Calls `getBlockNumber()`,
  `getChainId()`, `getBasefee()` through an `aggregate3` batch built by this
  tool and compares the results to `eth_blockNumber` / `eth_chainId`. Also runs
  an `aggregate3Value` batch. No key, no funds, no state change.

`getBlockNumber()` returns `block.number`. On rollups (Arbitrum, Optimism, Base)
that is the L1 block, not the L2 head, so the live check only requires the
chain id to match exactly.

## Notes

- `MULTICALL_MAX_CALLS` (default 200) caps the batch size at encode time. A
  single `aggregate3` transaction of a few hundred calls is normal; thousands
  will exceed the block gas limit.
- The keccak256 in this file is the original Keccak padding, not SHA3-256.
  Ethereum selectors use the former.
- `aggregate3Value` transfers value inside the call loop, so the target sees
  `msg.value` set per call. An empty `callData` with a value is a plain transfer.
- A batch is atomic for the outer transaction. `allowFailure=true` means a
  failed inner call returns `success=false` and the rest still runs; it does not
  roll back the earlier calls.
