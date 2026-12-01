# GuardedPay TapeOut

**X Layer `x402` Micropayment Escrow × TapeOut Gate-Level Silicon Fuse (`NAND` + `SR_LATCH`) × Proof-of-Data (`PoD`) Byte-Verified Auto-Settlement**

Built 100% natively for **OKX X Layer — TapeOut Accelerate** (`Chain ID 196` Mainnet / `Chain ID 1952` Testnet, canonical 6-decimal USDT `0x1E4a5963aBFD975d8c9021ce480b42188849D41d`).

---

## Key Protocol Identifiers & Artifacts

| Artifact | Canonical Value / Path |
| :--- | :--- |
| **Target Chain** | OKX X Layer Mainnet (`Chain ID 196`, `https://rpc.xlayer.tech`) & Testnet (`Chain ID 1952`, `https://testrpc.xlayer.tech`) |
| **Settlement Asset** | Canonical X Layer USDT (`0x1E4a5963aBFD975d8c9021ce480b42188849D41d`, `6` decimals) |
| **Canonical TapeOut X Layer Anchors** | `ProcessorFactory` `0x1f09DAeFA827f02CBb40967cc91b259763760761` · `SiteRegistry` `0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6` · `DeWEB Hub` `0xe61A9C7213a6Aa616C246a2B569e555B417b25ee` |
| **Bytecode SHA-256 (`TAPC` v1)** | `0x88e8a66ba55dbfe2f3403b344d82adb45280428cfbc88b096a7c62def6225401` |
| **Reference Bound `circuitId`** | `keccak256(abi.encode(owner, salt, sha256(bytecode)))` (reference owner digest: `0xfbed4e4d256e8d7b3e046c03321512c7fdcf01dcfc41ba96a88e651133ab86d9`) |
| **Gate-Level Transistor BOM & TAP-02** | `376` packed 32-bit `TAPC` instructions (`375 NAND + 1 SR_LATCH`, `416 / 512` wires) + conforming **TAP-02** netlist (`guardedpay_fuse_v1.tap02.bin`, `2,657` bytes, `nIn=34, nOut=2, nState=1`) |
| **DeWEB SiteBundle (`TAP-10` / `TAP-11`)** | `deweb_ui/guardedpay_audit.tape.json` (`18` shards, `tape://<#ID>.2.<cpuNum>.tape/index.html` + TAP-11 `0.1` manifest template; local staging ready for `SiteRegistry` upload) |

---

## Security-Hardened Architecture

1. **`tapeout_circuit/` — Gate-Level Logic Synthesizer, TAP-02 Exporter & Deterministic VM**
   - `netlist_compiler.py`: Synthesizes 16-bit unsigned magnitude comparators (`amount_units <= max_budget_units` with ceiling-rounded micro-USDT dust protection), dual-slot 16-bit SHA-256 vendor tag comparators, and stateful `SR_LATCH` hardware breakers into both `TAPC` v1 bytecode and official **TAP-02** (`0x00` NAND / `0x01` LATCH) binary netlists (`guardedpay_fuse_v1.tap02.bin`).
   - `executor.py`: Bit-exact 512-wire bitplane VM (`wires0`, `wires1`) generating 98-byte preimage SHA-256 silicon state commitments bound to `circuitId = keccak256(abi.encode(owner, salt, sha256(bytecode)))`.

2. **`contracts/` — Hardened X Layer Solidity Smart Contracts (`solc 0.8.28`, `Apache-2.0`)**
   - `ITapeOutEcosystem.sol` & `ITapeOutProcessor.sol`: Official X Layer TapeOut read-only interfaces (`ProcessorFactory`, `TAP-02 Processor`, `SiteRegistry`, `DeWEB Hub`) and hardened circuit processor interface.
   - `TapeOutCircuitProcessor.sol`: Anti-front-running `circuitId = keccak256(abi.encode(msg.sender, salt, sha256(bytecode)))`, tenant-isolated authorized buyers (`isBuyerAuthorized`), full 20-byte seller address allowlist (`isVendorAuthorized`), EVM bytecode gate execution, and owner-only `resetCircuitLatch()`.
   - `TapeOutEscrowX402.sol`: Enforces tenant binding (`p.buyer == circuitOwner || isBuyerAuthorized`), full 160-bit seller allowlist + 16-bit circuit tag check, EIP-712 + **EIP-1271** (OKX AA smart account) signature verification, strict settlement role separation (only `o.seller` or governance-authorized independent arbiters can call `submitPoDAndSettle()` — buyers are strictly forbidden from self-submitting PoD and reclaim timeout refunds only after `deadline + EXPIRY_GRACE_SECONDS`), and automatic `99.50%` / `0.50%` commercial split or `FROZEN` + `SR_LATCH` hardware trip on PoD mismatch.

3. **`x402_gateway/` — Guard-First HTTP `402` Gateway, EIP-712 Engine & Live TapeOut RPC**
   - `crypto_eip712.py`: Pure-Python Ethereum `keccak256` (`0x01` domain byte) + RFC 6979 low-`s` `secp256k1` ECDSA cross-verified against `ethers@6` and Solidity `ecrecover`.
   - `pod_merkle.py`: Chunked SHA-256 binary Merkle builder, branch inclusion prover, and TAP-10 DeWEB SiteBundle packager.
   - `injection_guard.py` & `benchmark_200.py`: `<untrusted_vendor_payload>` boundary isolation, Unicode NFKC normalization, zero-width stripping, Base64 decoding, and 7 deterministic prompt-injection/privilege-escalation categories (`100.0%` recall across `140` synthetic attacks, `0.0%` false-positive rate across `60` benign x402 calls).
   - `http_x402.py` & `xlayer_rpc.py`: `GuardedX402AgentClient` runs `PromptInjectionGuard` **before** numeric/address parsing; `X402DataProviderServer` strictly verifies EIP-712 signatures & buyer identity in `X-Payment-402`; `XLayerRPCClient` queries live X Layer Mainnet (196) `ProcessorFactory`, `SiteRegistry`, and `DeWEB Hub`.

4. **`deweb_ui/` — Self-Contained DeWEB (`.tape`) Silicon Audit Terminal**
   - Zero-CDN audit console (`index.html`, Obsidian `#141413` + Silicon Amber `#D97706` + Pine Green `#15803D` + Cinnabar Red `#DC2626`) with real **EIP-1193** (`window.okxwallet || window.ethereum`) connection & `eth_signTypedData_v4`, live X Layer Mainnet `ProcessorFactory` / `SiteRegistry` / `DeWEB Hub` read-only `eth_call` telemetry, NFKC/Zero-Width/Base64 aligned prompt firewall, NaN-safe input validation, and honest **Local EVM / X Layer Read-Only Simulation** status framing.

---

## Verification & Live Deployment

```bash
# 1. Compile Solidity contracts (solc 0.8.28) & run Chain ID 196 EVM + 4 Red-Team PoC tests
npm run compile
npm test

# 2. Run Python end-to-end suite (TAP-02 parity, EIP-712, Guard-first HTTP 402, 200-case benchmark, Live X Layer TapeOut RPC, Color/Anti-Fraud Audit)
PYTHONPATH=. python3 -m pytest -v -W error tests/test_full_protocol.py

# 3. Preflight dry-run (queries live X Layer ProcessorFactory/SiteRegistry/DeWEB Hub)
node scripts/deploy_xlayer.mjs mainnet --dry-run

# 4. Broadcast live deployment to X Layer Mainnet (196) or Testnet (1952) with an OKB-funded wallet
XLAYER_DEPLOYER_KEY="<YOUR_SELF_CUSTODIAL_KEY>" npm run deploy:mainnet
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Repository: `https://github.com/Qidianyan/guardedpay-xlayer-tapeout`
