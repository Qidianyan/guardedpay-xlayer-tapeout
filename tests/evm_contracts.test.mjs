/**
 * Real EVM Execution, Cross-Language Parity & Red-Team Security PoC Suite (`node --test`)
 *
 * Compiles hardened contracts with `solc 0.8.28`, deploys them onto `@ethereumjs/vm`
 * (OKX X Layer Mainnet Chain ID 196), and verifies:
 *   1. Owner+salt-bound Circuit ID parity (`keccak256(abi.encode(owner, salt, sha256(bytecode)))`)
 *      and 32-byte SHA-256 `stateDigest` bit-exact parity across Python VM & Solidity EVM.
 *   2. Happy-path x402 Lock, seller PoD settlement (99.5% / 0.5% split), guardrails & latch trip/reset.
 *   3. Red-Team PoC #1: Cross-tenant SR_LATCH circuit trip DoS blocked (`UnauthorizedCircuitBuyer`).
 *   4. Red-Team PoC #2: Buyer front-run self-freeze blocked (`UnauthorizedSettlementCaller`),
 *      authorized independent Arbiter PoD freeze, and `deadline + EXPIRY_GRACE_SECONDS` enforcement.
 *   5. Red-Team PoC #3: Mempool `circuitId` front-running hijack prevented by sender-bound derivation.
 *   6. Red-Team PoC #4: Real 16-bit SHA-256 vendor tag collision mined in Node.js blocked by
 *      full 20-byte on-chain seller allowlist (`UnauthorizedVendorAddress`).
 *   7. EIP-1271 Contract Wallet (OKX AA Smart Account) verification in `_recoverSigner`.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Block } from "@ethereumjs/block";
import { VM } from "@ethereumjs/vm";
import { Common, Chain, Hardfork } from "@ethereumjs/common";
import { LegacyTransaction } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { ethers } from "ethers";
import solc from "solc";

import { compileAllContracts } from "../scripts/compile_contracts.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const netlistPath = path.resolve(
  __dirname,
  "../tapeout_circuit/artifacts/guardedpay_fuse_v1.netlist.json"
);

function deriveTestWallet(seedLabel) {
  const privHex =
    "0x" +
    crypto
      .createHash("sha256")
      .update(`GUARDEDPAY_TAPEOUT_EPHEMERAL_KEY::${seedLabel}`, "utf8")
      .digest("hex");
  return new ethers.Wallet(privHex);
}

function compileInMemoryEip1271Wallet() {
  const source = `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

interface IERC20Approve {
    function approve(address spender, uint256 amount) external returns (bool);
}

contract OKXAASmartAccount1271 {
    address public immutable signerOwner;
    bytes4 private constant MAGIC = 0x1626ba7e;

    constructor(address owner_) {
        signerOwner = owner_;
    }

    function approveToken(address token, address spender, uint256 amount) external {
        require(msg.sender == signerOwner, "only owner");
        require(IERC20Approve(token).approve(spender, amount), "approve failed");
    }

    function isValidSignature(bytes32 digest, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return 0xffffffff;
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return 0xffffffff;
        }
        address rec = ecrecover(digest, v, r, s);
        return rec == signerOwner ? MAGIC : bytes4(0xffffffff);
    }
}`;
  const input = {
    language: "Solidity",
    sources: { "OKXAASmartAccount1271.sol": { content: source } },
    settings: {
      evmVersion: "paris",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { "*": { "*": ["abi", "evm.bytecode.object"] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errs = (out.errors || []).filter((e) => e.severity === "error");
  assert.equal(errs.length, 0, JSON.stringify(errs));
  const data = out.contracts["OKXAASmartAccount1271.sol"].OKXAASmartAccount1271;
  return {
    contractName: "OKXAASmartAccount1271",
    abi: data.abi,
    bytecode: "0x" + data.evm.bytecode.object,
  };
}

function computePodMerkleRootJs(chunkBuffers) {
  const chunkHashes = chunkBuffers.map((buf) =>
    crypto.createHash("sha256").update(buf).digest()
  );
  let layer = chunkHashes.map((ch, idx) => {
    const idxBuf = Buffer.alloc(4);
    idxBuf.writeUInt32BE(idx, 0);
    return crypto.createHash("sha256").update(Buffer.concat([idxBuf, ch])).digest();
  });
  while (layer.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < layer.length; i += 2) {
      next.push(
        crypto
          .createHash("sha256")
          .update(Buffer.concat([layer[i], layer[i + 1]]))
          .digest()
      );
    }
    if (layer.length % 2 === 1) {
      next.push(layer[layer.length - 1]);
    }
    layer = next;
  }
  return {
    rootHex: "0x" + layer[0].toString("hex"),
    chunkHexes: chunkHashes.map((c) => "0x" + c.toString("hex")),
  };
}

function assertRevertReason(res, iface, expectedErrorName, contextMsg) {
  assert.notEqual(res.execResult.exceptionError, undefined, `${contextMsg} must revert`);
  const retHex = bytesToHex(res.execResult.returnValue || new Uint8Array());
  if (expectedErrorName && retHex && retHex !== "0x") {
    const parsed = iface.parseError(retHex);
    assert.equal(
      parsed?.name,
      expectedErrorName,
      `${contextMsg}: expected error ${expectedErrorName}, got ${parsed?.name || retHex}`
    );
  }
}

class XLayerEvmHarness {
  constructor(vm, common) {
    this.vm = vm;
    this.common = common;
    this.blockTimestamp = 1_795_000_000n;
  }

  static async create(chainId = 196) {
    const common = Common.custom(
      { chainId, networkId: chainId },
      { baseChain: Chain.Mainnet, hardfork: Hardfork.Paris }
    );
    const vm = await VM.create({ common });
    return new XLayerEvmHarness(vm, common);
  }

  advanceTime(seconds) {
    this.blockTimestamp += BigInt(seconds);
  }

  async fundNativeGas(addressHex) {
    const addr = new Address(hexToBytes(addressHex));
    const acct = new Account(0n, 10n ** 21n); // 1,000 OKB for gas
    await this.vm.stateManager.putAccount(addr, acct);
  }

  async sendTx(wallet, toHex, dataHex, gasLimit = 6_000_000n) {
    const acct = await this.vm.stateManager.getAccount(
      new Address(hexToBytes(wallet.address))
    );
    const nonce = acct ? acct.nonce : 0n;

    const txData = {
      nonce,
      gasPrice: 1_000_000_000n,
      gasLimit,
      value: 0n,
      data: hexToBytes(dataHex),
    };
    if (toHex) {
      txData.to = hexToBytes(toHex);
    }
    const tx = LegacyTransaction.fromTxData(txData, { common: this.common }).sign(
      hexToBytes(wallet.privateKey)
    );
    const block = Block.fromBlockData(
      { header: { timestamp: this.blockTimestamp, gasLimit: 30_000_000n } },
      { common: this.common }
    );
    return await this.vm.runTx({
      tx,
      block,
      skipBlockGasLimitValidation: true,
    });
  }

  async deployContract(wallet, artifact, constructorArgs = []) {
    const iface = new ethers.Interface(artifact.abi);
    const deployData = ethers.concat([
      artifact.bytecode,
      iface.encodeDeploy(constructorArgs),
    ]);
    const res = await this.sendTx(wallet, null, deployData, 8_000_000n);
    assert.equal(
      res.execResult.exceptionError,
      undefined,
      `Deploy ${artifact.contractName} reverted`
    );
    const createdAddr = ethers.getAddress(bytesToHex(res.createdAddress.bytes));
    return { address: createdAddr, iface, gasUsed: res.totalGasSpent };
  }

  async callContractTx(wallet, contractObj, fnName, args = []) {
    const dataHex = contractObj.iface.encodeFunctionData(fnName, args);
    return await this.sendTx(wallet, contractObj.address, dataHex, 3_000_000n);
  }

  async staticCall(callerAddress, contractObj, fnName, args = []) {
    const dataHex = contractObj.iface.encodeFunctionData(fnName, args);
    const callRes = await this.vm.evm.runCall({
      caller: new Address(hexToBytes(callerAddress)),
      to: new Address(hexToBytes(contractObj.address)),
      data: hexToBytes(dataHex),
      gasLimit: 3_000_000n,
    });
    assert.equal(
      callRes.execResult.exceptionError,
      undefined,
      `Static call ${fnName} reverted`
    );
    return contractObj.iface.decodeFunctionResult(
      fnName,
      bytesToHex(callRes.execResult.returnValue)
    );
  }
}

async function setupBaseFixture() {
  const { compiled } = compileAllContracts(true);
  const netlist = JSON.parse(fs.readFileSync(netlistPath, "utf8"));
  const harness = await XLayerEvmHarness.create(196);

  const ownerWallet = deriveTestWallet("evm_circuit_owner");
  const buyerWallet = deriveTestWallet("evm_buyer_principal");
  const vendorAlphaWallet = deriveTestWallet("xlayer_alpha_data_provider_v1");
  const vendorBetaWallet = deriveTestWallet("xlayer_zkevm_audit_provider_v1");
  const rogueWallet = deriveTestWallet("evm_rogue_unlisted_seller");
  const arbiterWallet = deriveTestWallet("evm_independent_arbiter");
  const treasuryWallet = deriveTestWallet("evm_protocol_fee_treasury");
  const aaSignerWallet = deriveTestWallet("evm_okx_aa_signer");

  assert.equal(
    vendorAlphaWallet.address,
    netlist.erc721_container.immutable_silicon_params.authorized_vendors[0]
  );
  assert.equal(
    vendorBetaWallet.address,
    netlist.erc721_container.immutable_silicon_params.authorized_vendors[1]
  );

  for (const w of [
    ownerWallet,
    buyerWallet,
    vendorAlphaWallet,
    vendorBetaWallet,
    rogueWallet,
    arbiterWallet,
    treasuryWallet,
    aaSignerWallet,
  ]) {
    await harness.fundNativeGas(w.address);
  }

  const usdt = await harness.deployContract(ownerWallet, compiled.XLayerStandardUSDT6);
  const processor = await harness.deployContract(ownerWallet, compiled.TapeOutCircuitProcessor);
  const escrow = await harness.deployContract(ownerWallet, compiled.TapeOutEscrowX402, [
    usdt.address,
    processor.address,
    treasuryWallet.address,
    50,
    10_000,
  ]);

  await harness.callContractTx(ownerWallet, usdt, "mint", [
    buyerWallet.address,
    1_000_000_000n,
  ]);
  await harness.callContractTx(buyerWallet, usdt, "approve", [
    escrow.address,
    ethers.MaxUint256,
  ]);
  await harness.callContractTx(ownerWallet, usdt, "mint", [
    rogueWallet.address,
    100_000_000n,
  ]);
  await harness.callContractTx(rogueWallet, usdt, "approve", [
    escrow.address,
    ethers.MaxUint256,
  ]);

  const circuitSalt = netlist.circuit_salt;
  const regRes = await harness.callContractTx(ownerWallet, processor, "registerCircuit", [
    netlist.bytecode_hex,
    escrow.address,
    circuitSalt,
    buyerWallet.address,
    [vendorAlphaWallet.address, vendorBetaWallet.address],
  ]);
  assert.equal(regRes.execResult.exceptionError, undefined);

  const [computedId] = await harness.staticCall(ownerWallet.address, processor, "computeCircuitId", [
    ownerWallet.address,
    circuitSalt,
    netlist.bytecode_hex,
  ]);
  assert.equal(computedId.toLowerCase(), netlist.circuit_id.toLowerCase());

  const domain = {
    name: "GuardedPayTapeOutX402",
    version: "1",
    chainId: 196,
    verifyingContract: escrow.address,
  };
  const types = {
    MandateLock: [
      { name: "orderId", type: "bytes32" },
      { name: "circuitId", type: "bytes32" },
      { name: "buyer", type: "address" },
      { name: "seller", type: "address" },
      { name: "amountMicroUsdt", type: "uint256" },
      { name: "expectedPodRoot", type: "bytes32" },
      { name: "chunkCount", type: "uint32" },
      { name: "deadline", type: "uint64" },
      { name: "expectedCircuitDigest", type: "bytes32" },
    ],
  };

  return {
    compiled,
    netlist,
    harness,
    usdt,
    processor,
    escrow,
    circuitSalt,
    domain,
    types,
    wallets: {
      ownerWallet,
      buyerWallet,
      vendorAlphaWallet,
      vendorBetaWallet,
      rogueWallet,
      arbiterWallet,
      treasuryWallet,
      aaSignerWallet,
    },
  };
}

test("X Layer (Chain ID 196) Full EVM Lifecycle: Circuit VM Parity, x402 Lock, PoD Settle & LATCH Trip", async () => {
  const ctx = await setupBaseFixture();
  const { netlist, harness, usdt, processor, escrow, domain, types, wallets } = ctx;
  const { ownerWallet, buyerWallet, vendorAlphaWallet, rogueWallet, treasuryWallet } = wallets;

  const [decimals] = await harness.staticCall(ownerWallet.address, usdt, "decimals", []);
  assert.equal(Number(decimals), 6);

  const [tokenId, cOwner, cOp, gateCount, nandCount, latchCount, latchTripped] =
    await harness.staticCall(ownerWallet.address, processor, "getCircuitMetadata", [
      netlist.circuit_id,
    ]);
  assert.equal(Number(tokenId), 1);
  assert.equal(cOwner, ownerWallet.address);
  assert.equal(cOp, escrow.address);
  assert.equal(Number(gateCount), 376);
  assert.equal(Number(nandCount), 375);
  assert.equal(Number(latchCount), 1);
  assert.equal(latchTripped, false);

  // Bit-Exact Silicon State Digest Parity Check across Python & Solidity EVM
  for (const vecKey of ["valid_0_50_usdt", "over_budget_500_usdt", "unauthorized_vendor"]) {
    const gv = netlist.golden_vectors[vecKey];
    const [allowOut, latchOut, stateDigest] = await harness.staticCall(
      ownerWallet.address,
      processor,
      "evaluateCircuit",
      [netlist.circuit_id, gv.amount_units, gv.vendor_tag, gv.mandate_valid]
    );
    assert.equal(allowOut, gv.allow_out, `allowOut mismatch on ${vecKey}`);
    assert.equal(latchOut, gv.latch_out, `latchOut mismatch on ${vecKey}`);
    assert.equal(
      stateDigest.toLowerCase(),
      gv.state_digest.toLowerCase(),
      `32-byte SHA-256 silicon stateDigest mismatch on ${vecKey}`
    );
  }

  // Happy-Path x402 Lock + PoD 3-Shard Auto-Settlement ($0.500000 USDT)
  const authenticShards = [
    Buffer.from('{"shard":0,"xlayer_block":76225449,"whale_flow_usdt":4829100}'),
    Buffer.from('{"shard":1,"dex":"OKX_DEX","pair":"OKB/USDT","spread_bps":4}'),
    Buffer.from('{"shard":2,"zkevm_verified":true,"tap10_uri":"tape://1.2.0.tape/alpha-01"}'),
  ];
  const pod1 = computePodMerkleRootJs(authenticShards);
  const [solPodRoot] = await harness.staticCall(buyerWallet.address, escrow, "computePoDRoot", [
    pod1.chunkHexes,
  ]);
  assert.equal(solPodRoot.toLowerCase(), pod1.rootHex.toLowerCase());

  const orderId1 = ethers.id("XLAYER_ORDER_001");
  const lockParams1 = {
    orderId: orderId1,
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 500_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 3,
    deadline: harness.blockTimestamp + 3600n,
    expectedCircuitDigest: netlist.golden_vectors.valid_0_50_usdt.state_digest,
  };
  const sig1 = await buyerWallet.signTypedData(domain, types, lockParams1);
  const lockTx1 = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    lockParams1,
    sig1,
  ]);
  assert.equal(lockTx1.execResult.exceptionError, undefined, "Valid x402 lock failed");

  const settleTx1 = await harness.callContractTx(vendorAlphaWallet, escrow, "submitPoDAndSettle", [
    orderId1,
    pod1.chunkHexes,
    "tape://1.2.0.tape/orders/001",
  ]);
  assert.equal(settleTx1.execResult.exceptionError, undefined, "PoD settlement failed");

  const [sellerBal1] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    vendorAlphaWallet.address,
  ]);
  const [treasuryBal1] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    treasuryWallet.address,
  ]);
  assert.equal(sellerBal1, 497_500n);
  assert.equal(treasuryBal1, 2_500n);

  // Guardrail Rejections: Over-budget, Dust, Rogue Vendor, Forged Signature
  const overLockParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_OVER_500"),
    amountMicroUsdt: 500_000_000n,
    expectedCircuitDigest: netlist.golden_vectors.over_budget_500_usdt.state_digest,
  };
  const overSig = await buyerWallet.signTypedData(domain, types, overLockParams);
  const overRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    overLockParams,
    overSig,
  ]);
  assertRevertReason(overRes, escrow.iface, "CircuitGuardrailBlocked", "Over-budget");

  const [, , dustDigest] = await harness.staticCall(ownerWallet.address, processor, "evaluateCircuit", [
    netlist.circuit_id,
    201,
    netlist.golden_vectors.valid_0_50_usdt.vendor_tag,
    true,
  ]);
  const dustParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_DUST_2_000001"),
    amountMicroUsdt: 2_000_001n,
    expectedCircuitDigest: dustDigest,
  };
  const dustSig = await buyerWallet.signTypedData(domain, types, dustParams);
  const dustRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    dustParams,
    dustSig,
  ]);
  assertRevertReason(dustRes, escrow.iface, "CircuitGuardrailBlocked", "Dust ceiling");

  const rogueTag = crypto
    .createHash("sha256")
    .update(hexToBytes(rogueWallet.address))
    .digest()
    .readUInt16BE(0);
  const [, , rogueDigest] = await harness.staticCall(ownerWallet.address, processor, "evaluateCircuit", [
    netlist.circuit_id,
    50,
    rogueTag,
    true,
  ]);
  const rogueParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_ROGUE_VENDOR"),
    seller: rogueWallet.address,
    expectedCircuitDigest: rogueDigest,
  };
  const rogueSig = await buyerWallet.signTypedData(domain, types, rogueParams);
  const rogueRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    rogueParams,
    rogueSig,
  ]);
  assertRevertReason(rogueRes, escrow.iface, "UnauthorizedVendorAddress", "Rogue vendor");

  const forgedParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_FORGED_SIG"),
  };
  const forgedSig = await rogueWallet.signTypedData(domain, types, forgedParams);
  const forgedRes = await harness.callContractTx(rogueWallet, escrow, "lockPaymentX402", [
    forgedParams,
    forgedSig,
  ]);
  assertRevertReason(forgedRes, escrow.iface, "InvalidMandateSignature", "Forged signature");

  // Seller PoD tamper -> On-Chain Freeze + Hardware SR_LATCH Fuse Trip!
  const [, , digest80] = await harness.staticCall(ownerWallet.address, processor, "evaluateCircuit", [
    netlist.circuit_id,
    80,
    netlist.golden_vectors.valid_0_50_usdt.vendor_tag,
    true,
  ]);
  const orderIdTampered = ethers.id("XLAYER_ORDER_TAMPERED_002");
  const lockParams2 = {
    orderId: orderIdTampered,
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 800_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 3,
    deadline: harness.blockTimestamp + 3600n,
    expectedCircuitDigest: digest80,
  };
  const sig2 = await buyerWallet.signTypedData(domain, types, lockParams2);
  const lockTx2 = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    lockParams2,
    sig2,
  ]);
  assert.equal(lockTx2.execResult.exceptionError, undefined);

  const tamperedShards = [
    authenticShards[0],
    Buffer.from('{"shard":1,"dex":"OKX_DEX","pair":"OKB/USDT","spread_bps":9}'),
    authenticShards[2],
  ];
  const tamperedPod = computePodMerkleRootJs(tamperedShards);

  const freezeTx = await harness.callContractTx(vendorAlphaWallet, escrow, "submitPoDAndSettle", [
    orderIdTampered,
    tamperedPod.chunkHexes,
    "tape://1.2.0.tape/orders/002-corrupt",
  ]);
  assert.equal(freezeTx.execResult.exceptionError, undefined);

  const [isTrippedNow] = await harness.staticCall(ownerWallet.address, processor, "isLatchTripped", [
    netlist.circuit_id,
  ]);
  assert.equal(isTrippedNow, true);

  const gvLatch = netlist.golden_vectors.latch_tripped_lockdown;
  const [allowLatched, latchOutLatched, digestLatched] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "evaluateCircuit",
    [netlist.circuit_id, gvLatch.amount_units, gvLatch.vendor_tag, gvLatch.mandate_valid]
  );
  assert.equal(allowLatched, false);
  assert.equal(latchOutLatched, true);
  assert.equal(digestLatched.toLowerCase(), gvLatch.state_digest.toLowerCase());

  const postTripParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_POST_TRIP_003"),
    amountMicroUsdt: 100_000n,
    expectedCircuitDigest: digestLatched,
  };
  const postTripSig = await buyerWallet.signTypedData(domain, types, postTripParams);
  const blockedRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    postTripParams,
    postTripSig,
  ]);
  assertRevertReason(blockedRes, escrow.iface, "CircuitLatchAlreadyTripped", "Tripped latch block");

  const unauthorizedReset = await harness.callContractTx(
    rogueWallet,
    processor,
    "resetCircuitLatch",
    [netlist.circuit_id]
  );
  assertRevertReason(unauthorizedReset, processor.iface, "UnauthorizedCircuitCaller", "Non-owner reset");

  const [buyerBeforeRefund] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    buyerWallet.address,
  ]);
  const refundRes = await harness.callContractTx(buyerWallet, escrow, "refundFrozenOrder", [
    orderIdTampered,
  ]);
  assert.equal(refundRes.execResult.exceptionError, undefined);
  const [buyerAfterRefund] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    buyerWallet.address,
  ]);
  assert.equal(buyerAfterRefund - buyerBeforeRefund, 800_000n);

  const ownerResetRes = await harness.callContractTx(ownerWallet, processor, "resetCircuitLatch", [
    netlist.circuit_id,
  ]);
  assert.equal(ownerResetRes.execResult.exceptionError, undefined);
  const [trippedAfterReset] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "isLatchTripped",
    [netlist.circuit_id]
  );
  assert.equal(trippedAfterReset, false);
});

test("Red-Team PoC #1: Cross-Tenant SR_LATCH Circuit Trip DoS is Blocked", async () => {
  const ctx = await setupBaseFixture();
  const { netlist, harness, processor, escrow, domain, types, wallets } = ctx;
  const { rogueWallet, vendorAlphaWallet, ownerWallet } = wallets;

  const authenticPod = computePodMerkleRootJs([Buffer.from("shard0")]);
  const crossTenantOrderId = ethers.id("POC1_CROSS_TENANT_DOS");
  const dosParams = {
    orderId: crossTenantOrderId,
    circuitId: netlist.circuit_id, // Victim's circuitId!
    buyer: rogueWallet.address, // Attacker tries to bind victim's circuitId using attacker's own wallet
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 10_000n,
    expectedPodRoot: authenticPod.rootHex,
    chunkCount: 1,
    deadline: harness.blockTimestamp + 3600n,
    expectedCircuitDigest: netlist.golden_vectors.valid_0_50_usdt.state_digest,
  };
  const dosSig = await rogueWallet.signTypedData(domain, types, dosParams);
  const lockAttempt = await harness.callContractTx(rogueWallet, escrow, "lockPaymentX402", [
    dosParams,
    dosSig,
  ]);
  assertRevertReason(
    lockAttempt,
    escrow.iface,
    "UnauthorizedCircuitBuyer",
    "Attacker binding victim circuitId"
  );

  // Direct latch trip attempt by non-owner / non-escrowOperator also blocked
  const directTripAttempt = await harness.callContractTx(
    rogueWallet,
    processor,
    "tripCircuitLatch",
    [netlist.circuit_id, ethers.id("FAKE_REASON")]
  );
  assertRevertReason(
    directTripAttempt,
    processor.iface,
    "UnauthorizedCircuitCaller",
    "Direct latch trip by attacker"
  );

  const [latchTripped] = await harness.staticCall(ownerWallet.address, processor, "isLatchTripped", [
    netlist.circuit_id,
  ]);
  assert.equal(latchTripped, false, "Victim circuit latch must stay intact");
});

test("Red-Team PoC #2: Buyer Front-Run Self-Freeze Blocked + Arbiter Settlement & Grace Expiry Refund", async () => {
  const ctx = await setupBaseFixture();
  const { netlist, harness, usdt, processor, escrow, domain, types, wallets } = ctx;
  const { ownerWallet, buyerWallet, vendorAlphaWallet, arbiterWallet } = wallets;

  // Authorize independent third-party arbiter
  const arbTx = await harness.callContractTx(ownerWallet, escrow, "setArbiter", [
    arbiterWallet.address,
    true,
  ]);
  assert.equal(arbTx.execResult.exceptionError, undefined);

  const pod1 = computePodMerkleRootJs([Buffer.from("valid-shard-a"), Buffer.from("valid-shard-b")]);
  const orderIdA = ethers.id("POC2_BUYER_FRONTRUN_A");
  const deadlineA = harness.blockTimestamp + 600n;
  const paramsA = {
    orderId: orderIdA,
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 500_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 2,
    deadline: deadlineA,
    expectedCircuitDigest: netlist.golden_vectors.valid_0_50_usdt.state_digest,
  };
  const sigA = await buyerWallet.signTypedData(domain, types, paramsA);
  const lockResA = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    paramsA,
    sigA,
  ]);
  assert.equal(lockResA.execResult.exceptionError, undefined);

  // Buyer tries to front-run submitPoDAndSettle with garbage hashes to self-freeze & cheat seller
  const fakeBadHashes = [ethers.id("GARBAGE_0"), ethers.id("GARBAGE_1")];
  const buyerSelfSubmit = await harness.callContractTx(
    buyerWallet,
    escrow,
    "submitPoDAndSettle",
    [orderIdA, fakeBadHashes, "tape://1.2.0.tape/fake"]
  );
  assertRevertReason(
    buyerSelfSubmit,
    escrow.iface,
    "UnauthorizedSettlementCaller",
    "Buyer front-run submitPoDAndSettle"
  );

  // Buyer also cannot early-refund before deadline + EXPIRY_GRACE_SECONDS (3600)
  const earlyRefund = await harness.callContractTx(buyerWallet, escrow, "refundExpiredOrder", [
    orderIdA,
  ]);
  assertRevertReason(
    earlyRefund,
    escrow.iface,
    "GracePeriodNotElapsed",
    "Early expiry refund before grace period"
  );

  // Advance clock past deadline + 3600s -> seller non-delivery timeout refund succeeds, late settle reverts
  harness.advanceTime(600 + 3601);
  const lateSettle = await harness.callContractTx(
    vendorAlphaWallet,
    escrow,
    "submitPoDAndSettle",
    [orderIdA, pod1.chunkHexes, "tape://1.2.0.tape/late"]
  );
  assertRevertReason(lateSettle, escrow.iface, "OrderDeadlineExpired", "Seller settle after grace");

  const [balBefore] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    buyerWallet.address,
  ]);
  const expiryRefund = await harness.callContractTx(buyerWallet, escrow, "refundExpiredOrder", [
    orderIdA,
  ]);
  assert.equal(expiryRefund.execResult.exceptionError, undefined);
  const [balAfter] = await harness.staticCall(ownerWallet.address, usdt, "balanceOf", [
    buyerWallet.address,
  ]);
  assert.equal(balAfter - balBefore, 500_000n);

  // Independent Arbiter CAN freeze a fraudulent delivery and trip SR_LATCH
  const orderIdB = ethers.id("POC2_ARBITER_VERIFIED_FREEZE");
  const paramsB = {
    ...paramsA,
    orderId: orderIdB,
    deadline: harness.blockTimestamp + 600n,
  };
  const sigB = await buyerWallet.signTypedData(domain, types, paramsB);
  const lockResB = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    paramsB,
    sigB,
  ]);
  assert.equal(lockResB.execResult.exceptionError, undefined);

  const arbiterFreeze = await harness.callContractTx(
    arbiterWallet,
    escrow,
    "submitPoDAndSettle",
    [orderIdB, fakeBadHashes, "tape://1.2.0.tape/arbiter-proof"]
  );
  assert.equal(arbiterFreeze.execResult.exceptionError, undefined);
  const [latchNow] = await harness.staticCall(ownerWallet.address, processor, "isLatchTripped", [
    netlist.circuit_id,
  ]);
  assert.equal(latchNow, true);
});

test("Red-Team PoC #3: Mempool circuitId Front-Running Hijack is Prevented", async () => {
  const ctx = await setupBaseFixture();
  const { netlist, harness, processor, escrow, circuitSalt, wallets } = ctx;
  const { rogueWallet, vendorAlphaWallet } = wallets;
  const freshVictim = deriveTestWallet("fresh_victim_deployer");
  await harness.fundNativeGas(freshVictim.address);

  // Attacker sees public bytecode + salt and front-runs registerCircuit first
  const attackerReg = await harness.callContractTx(rogueWallet, processor, "registerCircuit", [
    netlist.bytecode_hex,
    rogueWallet.address,
    circuitSalt,
    rogueWallet.address,
    [rogueWallet.address],
  ]);
  assert.equal(attackerReg.execResult.exceptionError, undefined);

  const [attackerCid] = await harness.staticCall(rogueWallet.address, processor, "computeCircuitId", [
    rogueWallet.address,
    circuitSalt,
    netlist.bytecode_hex,
  ]);
  const [victimCid] = await harness.staticCall(freshVictim.address, processor, "computeCircuitId", [
    freshVictim.address,
    circuitSalt,
    netlist.bytecode_hex,
  ]);
  assert.notEqual(attackerCid.toLowerCase(), victimCid.toLowerCase());

  // Victim registers the EXACT same public bytecode and salt -> MUST succeed with own owner/operator!
  const victimReg = await harness.callContractTx(freshVictim, processor, "registerCircuit", [
    netlist.bytecode_hex,
    escrow.address,
    circuitSalt,
    freshVictim.address,
    [vendorAlphaWallet.address],
  ]);
  assert.equal(victimReg.execResult.exceptionError, undefined, "Victim registration must not be front-run");

  const [actualOwner] = await harness.staticCall(freshVictim.address, processor, "circuitOwner", [
    victimCid,
  ]);
  assert.equal(actualOwner, freshVictim.address);
});

test("Red-Team PoC #4: 16-bit Vendor Tag Collision Blocked by Full 20-byte Allowlist + EIP-1271 AA Support", async () => {
  const ctx = await setupBaseFixture();
  const { netlist, harness, usdt, processor, escrow, domain, types, wallets } = ctx;
  const { ownerWallet, buyerWallet, vendorAlphaWallet, aaSignerWallet } = wallets;

  // Mine a REAL 16-bit SHA-256 vendor tag collision matching vendorAlphaWallet's Tag16!
  const targetTag16 = netlist.golden_vectors.valid_0_50_usdt.vendor_tag;
  let collidingAddress = null;
  for (let i = 0; i < 400_000; i++) {
    const candidateBytes = crypto
      .createHash("sha256")
      .update(`TAG16_COLLISION_SEARCH_${i}`)
      .digest()
      .subarray(12, 32);
    const tag16 = crypto.createHash("sha256").update(candidateBytes).digest().readUInt16BE(0);
    if (tag16 === targetTag16) {
      const candidateAddr = ethers.getAddress("0x" + candidateBytes.toString("hex"));
      if (candidateAddr.toLowerCase() !== vendorAlphaWallet.address.toLowerCase()) {
        collidingAddress = candidateAddr;
        break;
      }
    }
  }
  assert.ok(collidingAddress, "Failed to mine 16-bit SHA-256 vendor tag collision");

  // Demonstrate that the 16-bit circuit gate ALONE returns allowOut=true on the colliding tag
  const [circuitAllowOnly, , collidingDigest] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "evaluateCircuit",
    [netlist.circuit_id, 50, targetTag16, true]
  );
  assert.equal(circuitAllowOnly, true, "16-bit tag gate alone collides as expected");

  // Full 20-byte on-chain seller allowlist inside lockPaymentX402 MUST reject the colliding address!
  const pod1 = computePodMerkleRootJs([Buffer.from("collision-test")]);
  const collisionParams = {
    orderId: ethers.id("POC4_TAG16_COLLISION"),
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: collidingAddress,
    amountMicroUsdt: 500_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 1,
    deadline: harness.blockTimestamp + 3600n,
    expectedCircuitDigest: collidingDigest,
  };
  const collisionSig = await buyerWallet.signTypedData(domain, types, collisionParams);
  const collisionRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    collisionParams,
    collisionSig,
  ]);
  assertRevertReason(
    collisionRes,
    escrow.iface,
    "UnauthorizedVendorAddress",
    "16-bit vendor tag collision bypass"
  );

  // EIP-1271 Contract Wallet (OKX AA Smart Account) Mandate Signature Verification
  const aaArtifact = compileInMemoryEip1271Wallet();
  const aaWallet = await harness.deployContract(ownerWallet, aaArtifact, [aaSignerWallet.address]);

  // Authorize AA wallet on circuit, fund USDT, approve escrow
  const authAaTx = await harness.callContractTx(ownerWallet, processor, "setAuthorizedBuyer", [
    netlist.circuit_id,
    aaWallet.address,
    true,
  ]);
  assert.equal(authAaTx.execResult.exceptionError, undefined);
  await harness.callContractTx(ownerWallet, usdt, "mint", [aaWallet.address, 2_000_000n]);
  const approveAaTx = await harness.callContractTx(aaSignerWallet, aaWallet, "approveToken", [
    usdt.address,
    escrow.address,
    ethers.MaxUint256,
  ]);
  assert.equal(approveAaTx.execResult.exceptionError, undefined);

  const aaParams = {
    orderId: ethers.id("POC4_OKX_AA_EIP1271"),
    circuitId: netlist.circuit_id,
    buyer: aaWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 500_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 1,
    deadline: harness.blockTimestamp + 3600n,
    expectedCircuitDigest: netlist.golden_vectors.valid_0_50_usdt.state_digest,
  };
  // Bad EIP-1271 signature (signed by wrong key) must revert
  const badAaSig = await buyerWallet.signTypedData(domain, types, aaParams);
  const badAaRes = await harness.callContractTx(aaSignerWallet, escrow, "lockPaymentX402", [
    aaParams,
    badAaSig,
  ]);
  assertRevertReason(badAaRes, escrow.iface, "InvalidMandateSignature", "Invalid EIP-1271 sig");

  // Valid EIP-1271 signature signed by AA owner succeeds!
  const goodAaSig = await aaSignerWallet.signTypedData(domain, types, aaParams);
  const goodAaRes = await harness.callContractTx(aaSignerWallet, escrow, "lockPaymentX402", [
    aaParams,
    goodAaSig,
  ]);
  assert.equal(goodAaRes.execResult.exceptionError, undefined, "Valid EIP-1271 AA lock must succeed");
});
