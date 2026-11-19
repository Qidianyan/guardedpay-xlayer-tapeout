# GuardedPay TapeOut

**X Layer `x402` Micropayment Escrow × TapeOut Gate-Level Silicon Fuse (`NAND` + `SR_LATCH`) × Proof-of-Data (`PoD`) Byte-Verified Auto-Settlement**

Built 100% natively for **OKX X Layer — TapeOut Accelerate** (`Chain ID 196` Mainnet / `Chain ID 1952` Testnet, canonical 6-decimal USDT `0x1E4a5963aBFD975d8c9021ce480b42188849D41d`).

---

## Key Protocol Identifiers & Artifacts

| Artifact | Canonical Value / Path |
| :--- | :--- |
| **Target Chain** | OKX X Layer Mainnet (`Chain ID 196`, `https://rpc.xlayer.tech`) & Testnet (`Chain ID 1952`, `https://testrpc.xlayer.tech`) |
| **Settlement Asset** | Canonical X Layer USDT (`0x1E4a5963aBFD975d8c9021ce480b42188849D41d`, `6` decimals) |
| **TapeOut Circuit ID (`TAP-10`)** | `0x88e8a66ba55dbfe2f3403b344d82adb45280428cfbc88b096a7c62def6225401` |
| **Gate-Level Transistor BOM** | `376` packed 32-bit instructions (`375 × 2-Input NAND` [ERC-1155 ID `1`] + `1 × SR_LATCH` [ERC-1155 ID `2`]) across `416 / 512` silicon wires |
| **DeWEB `.tape` Container (`TAP-11`)** | `deweb_ui/guardedpay_audit.tape.json` (`13` shards, self-contained zero-CDN audit UI) |

---

## Architecture

1. **`tapeout_circuit/` — Gate-Level Logic Synthesizer & Deterministic VM**
   - `netlist_compiler.py`: Synthesizes 16-bit unsigned magnitude comparators (`amount_units <= max_budget_units` with ceiling-rounded micro-USDT dust protection), dual-slot 16-bit SHA-256 vendor tag comparators, and stateful `SR_LATCH` hardware breakers strictly from primitive `NAND` + `SR_LATCH` gates into `TAPC` v1 bytecode and JSON netlists.
   - `executor.py`: Bit-exact 512-wire bitplane VM (`wires0`, `wires1`) generating 98-byte preimage SHA-256 silicon state commitments identical to Solidity and Browser DeWEB.

2. **`contracts/` — X Layer Solidity Smart Contracts (`solc 0.8.28`)**
   - `ITapeOutProcessor.sol` & `TapeOutCircuitProcessor.sol`: Mints ERC-721 Circuit Containers, executes packed 32-bit `NAND` & `SR_LATCH` netlists directly in EVM memory, verifies SHA-256 silicon state digests, and persists hardware `SR_LATCH` trip states.
   - `TapeOutEscrowX402.sol`: Enforces EIP-712 `MandateLock` authorization + `ITapeOutProcessor` pre-lock gate evaluation on 6-decimal USDT. Verifies delivered data shards via `computePoDRoot`: byte-exact matches auto-release `99.50%` to the seller and `0.50%` protocol protection fee; any byte mismatch freezes funds on-chain (`OrderState.FROZEN`) and physically trips `SR_LATCH`!

3. **`x402_gateway/` — Native HTTP `402` Gateway, EIP-712 Engine & 7-Category Guardrail**
   - `crypto_eip712.py`: Pure-Python Ethereum `keccak256` (`0x01` domain byte) + RFC 6979 low-`s` `secp256k1` ECDSA cross-verified against `ethers@6` and Solidity `ecrecover`.
   - `pod_merkle.py`: Chunked SHA-256 binary Merkle builder, branch inclusion prover, and `TAP-11` `.tape` packager.
   - `injection_guard.py` & `benchmark_200.py`: `<untrusted_vendor_payload>` boundary isolation + 7 deterministic prompt-injection/privilege-escalation categories (`100.0%` recall across `140` attacks, `0.0%` false-positive rate across `60` benign x402 calls).
   - `http_x402.py` & `xlayer_rpc.py`: Multi-threaded HTTP `402 Payment Required` server, autonomous guarded buyer client, and live X Layer RPC inspector.

4. **`deweb_ui/` — Zero-Server DeWEB (`.tape`) Silicon Audit Terminal**
   - Self-contained single-page audit console (`index.html`, Obsidian `#141413` + Silicon Amber `#D97706` + Pine Green `#15803D` + Cinnabar Red `#DC2626`) running the real 376-gate `TAPC` bytecode and live editable 3-shard PoD SHA-256 Merkle inspector.

---

## Quick Verification

```bash
# 1. Compile Solidity contracts (solc 0.8.28) & run Chain ID 196 EVM lifecycle tests
npm run compile
npm test

# 2. Run Python end-to-end suite (Circuit VM, EIP-712, HTTP 402, 200-case benchmark, Live X Layer RPC, Color/Anti-Fraud Audit)
PYTHONPATH=. python3 -m pytest -v tests/test_full_protocol.py

# 3. Preflight or broadcast deployment to X Layer Mainnet (196)
XLAYER_DEPLOYER_KEY="<YOUR_SELF_CUSTODIAL_KEY>" npm run deploy:mainnet
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Repository: `https://github.com/Qidianyan/guardedpay-xlayer-tapeout`
