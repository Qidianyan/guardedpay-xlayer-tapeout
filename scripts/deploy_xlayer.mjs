/**
 * Deploy `TapeOutCircuitProcessor` + `TapeOutEscrowX402` and etch the compiled
 * `guardedpay_fuse_v1` gate-level circuit onto OKX X Layer Mainnet (196) or Testnet (1952).
 *
 * Also performs live read-only verification against canonical X Layer TapeOut infrastructure:
 *   - ProcessorFactory: 0x1f09DAeFA827f02CBb40967cc91b259763760761
 *   - SiteRegistry    : 0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6
 *   - DeWEB Hub       : 0xe61A9C7213a6Aa616C246a2B569e555B417b25ee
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

const TAPEOUT_XLAYER_ANCHORS = {
  processorFactory: "0x1f09DAeFA827f02CBb40967cc91b259763760761",
  containerOpener: "0x536adD8F30f03b69f6fbF29d425A816A0dC50106",
  siteRegistry: "0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6",
  domainBinding: "0x68809Fd2fb343aA57D0aeB7f33Defe477c9666f9",
  dewebHub: "0xe61A9C7213a6Aa616C246a2B569e555B417b25ee",
};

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

async function queryTapeOutEcosystem(provider, chainId) {
  if (chainId !== 196) {
    return { available: false, reason: "Canonical TAP-10 addresses are on X Layer Mainnet (196)" };
  }
  const factoryAbi = [
    "function cpuCount() view returns (uint256)",
    "function cpuAt(uint256) view returns (address)",
  ];
  const hubAbi = ["function MAX_PAYLOAD() view returns (uint256)"];
  const factory = new ethers.Contract(TAPEOUT_XLAYER_ANCHORS.processorFactory, factoryAbi, provider);
  const hub = new ethers.Contract(TAPEOUT_XLAYER_ANCHORS.dewebHub, hubAbi, provider);
  const [cpuCount, cpu0, maxPayload, siteCode] = await Promise.all([
    factory.cpuCount(),
    factory.cpuAt(0),
    hub.MAX_PAYLOAD(),
    provider.getCode(TAPEOUT_XLAYER_ANCHORS.siteRegistry),
  ]);
  return {
    available: true,
    processorFactory: TAPEOUT_XLAYER_ANCHORS.processorFactory,
    factoryCpuCount: Number(cpuCount),
    genesisCpu0: cpu0,
    siteRegistry: TAPEOUT_XLAYER_ANCHORS.siteRegistry,
    siteRegistryDeployed: siteCode && siteCode !== "0x",
    dewebHub: TAPEOUT_XLAYER_ANCHORS.dewebHub,
    dewebMaxPayload: Number(maxPayload),
  };
}

async function main() {
  const args = process.argv.slice(2).filter((a) => a !== "--dry-run");
  const dryRunFlag = process.argv.includes("--dry-run");
  const target = (args[0] || "mainnet").toLowerCase();
  const netCfg = NETWORKS[target];
  if (!netCfg) {
    throw new Error(`Unknown target '${target}'. Expected 'mainnet' or 'testnet'.`);
  }

  const provider = new ethers.JsonRpcProvider(netCfg.rpcUrl, netCfg.chainId);
  const blockNum = await provider.getBlockNumber();
  console.log(`[X Layer] Connected to ${netCfg.name} (chainId=${netCfg.chainId}) @ block #${blockNum}`);

  const tapeoutSnapshot = await queryTapeOutEcosystem(provider, netCfg.chainId);
  if (tapeoutSnapshot.available) {
    console.log(
      `[TapeOut Anchor] ProcessorFactory cpuCount=${tapeoutSnapshot.factoryCpuCount}, cpu0=${tapeoutSnapshot.genesisCpu0}, DeWEB MAX_PAYLOAD=${tapeoutSnapshot.dewebMaxPayload}, SiteRegistry=${tapeoutSnapshot.siteRegistryDeployed}`
    );
  }

  const { compiled } = compileAllContracts(true);
  const netlistPath = path.resolve(
    __dirname,
    "../tapeout_circuit/artifacts/guardedpay_fuse_v1.netlist.json"
  );
  const netlist = JSON.parse(fs.readFileSync(netlistPath, "utf8"));
  const circuitSalt = ethers.id("GUARDEDPAY_TAPEOUT_V1_SALT");
  const authorizedVendors = netlist.erc721_container.immutable_silicon_params.authorized_vendors;

  const deployerKey = process.env.XLAYER_DEPLOYER_KEY;
  if (!deployerKey || dryRunFlag) {
    console.log(
      "[Dry-Run Preflight] Set XLAYER_DEPLOYER_KEY (funded with OKB gas) without --dry-run to broadcast live deployment transactions."
    );
    console.log(`[Preflight] Bytecode SHA-256  : ${ethers.sha256(netlist.bytecode_hex)}`);
    console.log(`[Preflight] Circuit Salt      : ${circuitSalt}`);
    console.log(`[Preflight] Ref Circuit ID    : ${netlist.circuit_id}`);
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

  const buyerAddr = process.env.XLAYER_AUTHORIZED_BUYER || wallet.address;
  const boundCircuitId = await processor.computeCircuitId(
    wallet.address,
    circuitSalt,
    netlist.bytecode_hex
  );
  const regTx = await processor.registerCircuit(
    netlist.bytecode_hex,
    escrowAddr,
    circuitSalt,
    buyerAddr,
    authorizedVendors
  );
  const regReceipt = await regTx.wait();

  const deploymentManifest = {
    network: netCfg.name,
    chainId: netCfg.chainId,
    deployedAtBlock: regReceipt.blockNumber,
    deployerAddress: wallet.address,
    authorizedBuyerAddress: buyerAddr,
    processorAddress: processorAddr,
    escrowAddress: escrowAddr,
    settlementTokenAddress: tokenAddr,
    bytecodeSha256: ethers.sha256(netlist.bytecode_hex),
    circuitSalt,
    circuitId: boundCircuitId,
    circuitTokenId: 1,
    authorizedVendors,
    registerTxHash: regReceipt.hash,
    tapeoutEcosystemAnchors: tapeoutSnapshot,
  };

  const outPath = path.resolve(__dirname, `../contracts/artifacts/deployment_${target}.json`);
  fs.writeFileSync(outPath, JSON.stringify(deploymentManifest, null, 2));
  console.log("[Deployed]", JSON.stringify(deploymentManifest, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
