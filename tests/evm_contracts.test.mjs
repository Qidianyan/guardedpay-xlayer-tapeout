/**
 * Real EVM Execution & Cross-Language Parity Test Suite (`node --test`)
 *
 * Compiles `TapeOutCircuitProcessor.sol`, `TapeOutEscrowX402.sol`, and `XLayerStandardUSDT6.sol`
 * with `solc 0.8.28`, deploys them onto an `@ethereumjs/vm` instance configured to
 * **OKX X Layer Mainnet Chain ID 196**, and verifies:
 *   1. On-chain ERC-721 Circuit registration (`375 NAND + 1 SR_LATCH`) & exact `circuitId` parity.
 *   2. Bit-exact `stateDigest` parity between Python `TapeOutCircuitExecutor` and Solidity EVM
 *      across all 4 golden silicon test vectors.
 *   3. EIP-712 `MandateLock` signature verification, 6-decimal USDT lock, and PoD SHA-256 Merkle
 *      auto-settlement (`99.50%` seller payout + `0.50%` protocol fee).
 *   4. Hardware NAND guardrail rejection for over-budget (`$500`), sub-quantum ceiling dust (`$2.000001`),
 *      unauthorized seller, and forged EIP-712 signature.
 *   5. Corrupted PoD shard delivery -> automatic on-chain `FROZEN` state + physical `SR_LATCH`
 *      circuit-breaker trip -> subsequent `$0.10` session lockdown -> buyer refund -> owner reset!
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { VM } from "@ethereumjs/vm";
import { Common, Chain, Hardfork } from "@ethereumjs/common";
import { LegacyTransaction } from "@ethereumjs/tx";
import { Account, Address, bytesToHex, hexToBytes } from "@ethereumjs/util";
import { ethers } from "ethers";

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

class XLayerEvmHarness {
  constructor(vm, common) {
    this.vm = vm;
    this.common = common;
    this.nonces = new Map();
  }

  static async create(chainId = 196) {
    const common = Common.custom(
      { chainId, networkId: chainId },
      { baseChain: Chain.Mainnet, hardfork: Hardfork.Paris }
    );
    const vm = await VM.create({ common });
    return new XLayerEvmHarness(vm, common);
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
    const result = await this.vm.runTx({
      tx,
      skipBlockGasLimitValidation: true,
    });
    return result;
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
    const res = await this.sendTx(wallet, contractObj.address, dataHex, 3_000_000n);
    return res;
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

test("X Layer (Chain ID 196) Full EVM Lifecycle: Circuit VM Parity, x402 Lock, PoD Settle & LATCH Trip", async () => {
  const { compiled } = compileAllContracts(true);
  const netlist = JSON.parse(fs.readFileSync(netlistPath, "utf8"));

  const harness = await XLayerEvmHarness.create(196);

  const ownerWallet = deriveTestWallet("evm_circuit_owner");
  const buyerWallet = deriveTestWallet("evm_buyer_principal");
  const vendorAlphaWallet = deriveTestWallet("xlayer_alpha_data_provider_v1");
  const vendorBetaWallet = deriveTestWallet("xlayer_zkevm_audit_provider_v1");
  const rogueWallet = deriveTestWallet("evm_rogue_unlisted_seller");
  const treasuryWallet = deriveTestWallet("evm_protocol_fee_treasury");

  // Confirm derived vendor addresses match canonical etched silicon netlist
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
    treasuryWallet,
  ]) {
    await harness.fundNativeGas(w.address);
  }

  // 1. Deploy 6-decimal USDT, TapeOutCircuitProcessor & TapeOutEscrowX402 on Chain ID 196
  const usdt = await harness.deployContract(ownerWallet, compiled.XLayerStandardUSDT6);
  const processor = await harness.deployContract(ownerWallet, compiled.TapeOutCircuitProcessor);
  const escrow = await harness.deployContract(ownerWallet, compiled.TapeOutEscrowX402, [
    usdt.address,
    processor.address,
    treasuryWallet.address,
    50, // 0.50% protocol fee
    10_000, // 0.01 USDT quantum unit
  ]);

  // Verify 6-decimal precision on USDT
  const [decimals] = await harness.staticCall(ownerWallet.address, usdt, "decimals", []);
  assert.equal(Number(decimals), 6);

  // Mint 1,000.000000 USDT (1_000_000_000 micro-USDT) to buyer & approve escrow
  await harness.callContractTx(ownerWallet, usdt, "mint", [
    buyerWallet.address,
    1_000_000_000n,
  ]);
  await harness.callContractTx(buyerWallet, usdt, "approve", [
    escrow.address,
    ethers.MaxUint256,
  ]);

  // 2. Etch the 376-gate NAND + SR_LATCH circuit on-chain
  const regRes = await harness.callContractTx(ownerWallet, processor, "registerCircuit", [
    netlist.bytecode_hex,
    escrow.address,
  ]);
  assert.equal(regRes.execResult.exceptionError, undefined);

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

  // 3. Bit-Exact Silicon State Digest Parity Check across Python & Solidity EVM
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

  // Helper to build EIP-712 signature for `lockPaymentX402`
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

  // 4. Happy-Path x402 Lock + PoD 3-Shard Auto-Settlement ($0.500000 USDT = 500,000 micro-USDT)
  const authenticShards = [
    Buffer.from('{"shard":0,"xlayer_block":76225449,"whale_flow_usdt":4829100}'),
    Buffer.from('{"shard":1,"dex":"OKX_DEX","pair":"OKB/USDT","spread_bps":4}'),
    Buffer.from('{"shard":2,"zkevm_verified":true,"pod_schema":"TAP-11"}'),
  ];
  const pod1 = computePodMerkleRootJs(authenticShards);

  // Verify Solidity `computePoDRoot` matches JS/Python PoD Merkle root bit-for-bit
  const [solPodRoot] = await harness.staticCall(
    buyerWallet.address,
    escrow,
    "computePoDRoot",
    [pod1.chunkHexes]
  );
  assert.equal(solPodRoot.toLowerCase(), pod1.rootHex.toLowerCase());

  const orderId1 = ethers.id("XLAYER_ORDER_001");
  const lockParams1 = {
    orderId: orderId1,
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 500_000n, // $0.500000 USDT
    expectedPodRoot: pod1.rootHex,
    chunkCount: 3,
    deadline: 4_000_000_000n,
    expectedCircuitDigest: netlist.golden_vectors.valid_0_50_usdt.state_digest,
  };
  const sig1 = await buyerWallet.signTypedData(domain, types, lockParams1);

  const lockTx1 = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    lockParams1,
    sig1,
  ]);
  assert.equal(lockTx1.execResult.exceptionError, undefined, "Valid x402 lock failed");

  const settleTx1 = await harness.callContractTx(
    vendorAlphaWallet,
    escrow,
    "submitPoDAndSettle",
    [orderId1, pod1.chunkHexes, "web+tape://guardedpay.xlayer/orders/001"]
  );
  assert.equal(settleTx1.execResult.exceptionError, undefined, "PoD settlement failed");

  // Verify exact 99.5% / 0.5% commercial revenue split (497,500 seller / 2,500 treasury)
  const [sellerBal1] = await harness.staticCall(
    ownerWallet.address,
    usdt,
    "balanceOf",
    [vendorAlphaWallet.address]
  );
  const [treasuryBal1] = await harness.staticCall(
    ownerWallet.address,
    usdt,
    "balanceOf",
    [treasuryWallet.address]
  );
  assert.equal(sellerBal1, 497_500n);
  assert.equal(treasuryBal1, 2_500n);

  // 5. Guardrail Rejection Tests (Over-Budget $500, Dust $2.000001, Unauthorized Seller, Forged Sig)
  // 5a. Over-budget $500 USDT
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
  assert.notEqual(overRes.execResult.exceptionError, undefined, "Over-budget must revert");

  // 5b. Sub-quantum ceiling dust attack ($2.000001 USDT = 2,000,001 micro-USDT -> 201 units > 200 cap)
  const [, , dustDigest] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "evaluateCircuit",
    [netlist.circuit_id, 201, netlist.golden_vectors.valid_0_50_usdt.vendor_tag, true]
  );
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
  assert.notEqual(dustRes.execResult.exceptionError, undefined, "Dust ceiling attack must revert");

  // 5c. Rogue unlisted vendor
  const rogueTag = (crypto.createHash("sha256").update(hexToBytes(rogueWallet.address)).digest().readUInt16BE(0));
  const [, , rogueDigest] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "evaluateCircuit",
    [netlist.circuit_id, 50, rogueTag, true]
  );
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
  assert.notEqual(rogueRes.execResult.exceptionError, undefined, "Rogue vendor must revert");

  // 5d. Forged EIP-712 signature signed by attacker instead of buyer principal
  const forgedParams = {
    ...lockParams1,
    orderId: ethers.id("XLAYER_ORDER_FORGED_SIG"),
  };
  const forgedSig = await rogueWallet.signTypedData(domain, types, forgedParams);
  const forgedRes = await harness.callContractTx(rogueWallet, escrow, "lockPaymentX402", [
    forgedParams,
    forgedSig,
  ]);
  assert.notEqual(forgedRes.execResult.exceptionError, undefined, "Forged signature must revert");

  // 6. Corrupted PoD Delivery -> On-Chain Freeze + Hardware SR_LATCH Fuse Trip!
  const [, , digest80] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "evaluateCircuit",
    [netlist.circuit_id, 80, netlist.golden_vectors.valid_0_50_usdt.vendor_tag, true]
  );
  const orderIdTampered = ethers.id("XLAYER_ORDER_TAMPERED_002");
  const lockParams2 = {
    orderId: orderIdTampered,
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 800_000n, // $0.800000 USDT
    expectedPodRoot: pod1.rootHex,
    chunkCount: 3,
    deadline: 4_000_000_000n,
    expectedCircuitDigest: digest80,
  };
  const sig2 = await buyerWallet.signTypedData(domain, types, lockParams2);
  const lockTx2 = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    lockParams2,
    sig2,
  ]);
  assert.equal(lockTx2.execResult.exceptionError, undefined);

  // Seller flips 1 byte in Shard #1 and calls submitPoDAndSettle
  const tamperedShards = [
    authenticShards[0],
    Buffer.from('{"shard":1,"dex":"OKX_DEX","pair":"OKB/USDT","spread_bps":9}'), // 1 byte altered!
    authenticShards[2],
  ];
  const tamperedPod = computePodMerkleRootJs(tamperedShards);

  const freezeTx = await harness.callContractTx(
    vendorAlphaWallet,
    escrow,
    "submitPoDAndSettle",
    [orderIdTampered, tamperedPod.chunkHexes, "web+tape://guardedpay.xlayer/orders/002-corrupt"]
  );
  // Must NOT revert: must commit OrderState.FROZEN (3) + trip SR_LATCH on-chain!
  assert.equal(freezeTx.execResult.exceptionError, undefined);

  const [isTrippedNow] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "isLatchTripped",
    [netlist.circuit_id]
  );
  assert.equal(isTrippedNow, true, "SR_LATCH hardware fuse must be tripped after PoD mismatch!");

  // Verify Golden Vector #4 (`latch_tripped_lockdown` @ 10 units = $0.10 USDT) matches Python bit-for-bit!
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

  // 7. Subsequent valid $0.10 USDT request is physically blocked while SR_LATCH is tripped
  const postTripParams = {
    orderId: ethers.id("XLAYER_ORDER_POST_TRIP_003"),
    circuitId: netlist.circuit_id,
    buyer: buyerWallet.address,
    seller: vendorAlphaWallet.address,
    amountMicroUsdt: 100_000n,
    expectedPodRoot: pod1.rootHex,
    chunkCount: 3,
    deadline: 4_000_000_000n,
    expectedCircuitDigest: digestLatched,
  };
  const postTripSig = await buyerWallet.signTypedData(domain, types, postTripParams);
  const blockedRes = await harness.callContractTx(buyerWallet, escrow, "lockPaymentX402", [
    postTripParams,
    postTripSig,
  ]);
  assert.notEqual(blockedRes.execResult.exceptionError, undefined, "Tripped latch must block new orders");

  // Non-owner cannot reset the hardware latch
  const unauthorizedReset = await harness.callContractTx(
    rogueWallet,
    processor,
    "resetCircuitLatch",
    [netlist.circuit_id]
  );
  assert.notEqual(unauthorizedReset.execResult.exceptionError, undefined);

  // Buyer reclaims 100% of frozen $0.800000 USDT
  const [buyerBeforeRefund] = await harness.staticCall(
    ownerWallet.address,
    usdt,
    "balanceOf",
    [buyerWallet.address]
  );
  const refundRes = await harness.callContractTx(
    buyerWallet,
    escrow,
    "refundFrozenOrder",
    [orderIdTampered]
  );
  assert.equal(refundRes.execResult.exceptionError, undefined);
  const [buyerAfterRefund] = await harness.staticCall(
    ownerWallet.address,
    usdt,
    "balanceOf",
    [buyerWallet.address]
  );
  assert.equal(buyerAfterRefund - buyerBeforeRefund, 800_000n);

  // Human circuit owner resets SR_LATCH -> session operational again
  const ownerResetRes = await harness.callContractTx(
    ownerWallet,
    processor,
    "resetCircuitLatch",
    [netlist.circuit_id]
  );
  assert.equal(ownerResetRes.execResult.exceptionError, undefined);
  const [trippedAfterReset] = await harness.staticCall(
    ownerWallet.address,
    processor,
    "isLatchTripped",
    [netlist.circuit_id]
  );
  assert.equal(trippedAfterReset, false);
});
