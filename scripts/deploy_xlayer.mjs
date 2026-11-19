/**
 * Deploy `TapeOutCircuitProcessor` + `TapeOutEscrowX402` and etch the compiled
 * `guardedpay_fuse_v1` gate-level circuit onto OKX X Layer Mainnet (196) or Testnet (1952).
 *
 * Security rule: Reads deployer credential strictly from `process.env.XLAYER_DEPLOYER_KEY`.
 * Never stores private keys in source code or logs.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ethers } from "ethers";
import { compileAllContracts } from "./compile_contracts.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const NETWORKS = {
  mainnet: {
    name: "X Layer Mainnet",
    chainId: 196,
    rpcUrl: process.env.XLAYER_RPC_URL || "https://rpc.xlayer.tech",
    usdtAddress: "0x1E4a5963aBFD975d8c9021ce480b42188849D41d",
  },
  testnet: {
    name: "X Layer Testnet",
    chainId: 1952,
    rpcUrl: process.env.XLAYER_TESTNET_RPC_URL || "https://testrpc.xlayer.tech",
    usdtAddress: process.env.XLAYER_TESTNET_USDT || null,
  },
};

async function main() {
  const target = (process.argv[2] || "mainnet").toLowerCase();
  const netCfg = NETWORKS[target];
  if (!netCfg) {
    throw new Error(`Unknown target '${target}'. Expected 'mainnet' or 'testnet'.`);
  }

  const provider = new ethers.JsonRpcProvider(netCfg.rpcUrl, netCfg.chainId);
  const blockNum = await provider.getBlockNumber();
  console.log(`[X Layer] Connected to ${netCfg.name} (chainId=${netCfg.chainId}) @ block #${blockNum}`);

  const { compiled } = compileAllContracts(true);
  const netlistPath = path.resolve(
    __dirname,
    "../tapeout_circuit/artifacts/guardedpay_fuse_v1.netlist.json"
  );
  const netlist = JSON.parse(fs.readFileSync(netlistPath, "utf8"));

  const deployerKey = process.env.XLAYER_DEPLOYER_KEY;
  if (!deployerKey) {
    console.log(
      "[Dry-Run Preflight] Set XLAYER_DEPLOYER_KEY in environment to broadcast live deployment transactions."
    );
    console.log(`[Preflight] Circuit ID Ready : ${netlist.circuit_id}`);
    console.log(
      `[Preflight] Processor Bytecode: ${(compiled.TapeOutCircuitProcessor.bytecode.length - 2) / 2} bytes`
    );
    console.log(
      `[Preflight] Escrow Bytecode   : ${(compiled.TapeOutEscrowX402.bytecode.length - 2) / 2} bytes`
    );
    return;
  }

  const wallet = new ethers.Wallet(deployerKey, provider);
  console.log(`[Deployer] Broadcasting from ${wallet.address}`);

  const ProcessorFactory = new ethers.ContractFactory(
    compiled.TapeOutCircuitProcessor.abi,
    compiled.TapeOutCircuitProcessor.bytecode,
    wallet
  );
  const processor = await ProcessorFactory.deploy();
  await processor.waitForDeployment();
  const processorAddr = await processor.getAddress();

  let tokenAddr = netCfg.usdtAddress;
  if (!tokenAddr) {
    const TokenFactory = new ethers.ContractFactory(
      compiled.XLayerStandardUSDT6.abi,
      compiled.XLayerStandardUSDT6.bytecode,
      wallet
    );
    const token = await TokenFactory.deploy();
    await token.waitForDeployment();
    tokenAddr = await token.getAddress();
  }

  const EscrowFactory = new ethers.ContractFactory(
    compiled.TapeOutEscrowX402.abi,
    compiled.TapeOutEscrowX402.bytecode,
    wallet
  );
  const escrow = await EscrowFactory.deploy(
    tokenAddr,
    processorAddr,
    wallet.address,
    50, // 0.50% protocol fee
    10_000 // 0.01 USDT unit quantum
  );
  await escrow.waitForDeployment();
  const escrowAddr = await escrow.getAddress();

  const regTx = await processor.registerCircuit(netlist.bytecode_hex, escrowAddr);
  const regReceipt = await regTx.wait();

  const deploymentManifest = {
    network: netCfg.name,
    chainId: netCfg.chainId,
    deployedAtBlock: regReceipt.blockNumber,
    processorAddress: processorAddr,
    escrowAddress: escrowAddr,
    settlementTokenAddress: tokenAddr,
    circuitId: netlist.circuit_id,
    circuitTokenId: 1,
    registerTxHash: regReceipt.hash,
  };

  const outPath = path.resolve(__dirname, `../contracts/artifacts/deployment_${target}.json`);
  fs.writeFileSync(outPath, JSON.stringify(deploymentManifest, null, 2));
  console.log("[Deployed]", JSON.stringify(deploymentManifest, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
