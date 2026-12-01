import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(__dirname, "../contracts");
const artifactsDir = path.join(contractsDir, "artifacts");

export function compileAllContracts(writeArtifacts = true) {
  const sourceFiles = [
    "ITapeOutEcosystem.sol",
    "ITapeOutProcessor.sol",
    "TapeOutCircuitProcessor.sol",
    "TapeOutEscrowX402.sol",
    "XLayerStandardUSDT6.sol",
  ];

  const sources = {};
  for (const file of sourceFiles) {
    const fullPath = path.join(contractsDir, file);
    sources[file] = { content: fs.readFileSync(fullPath, "utf8") };
  }

  const input = {
    language: "Solidity",
    sources,
    settings: {
      evmVersion: "paris",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: {
        "*": {
          "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"],
        },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter((e) => e.severity === "error");
  const warnings = (output.errors || []).filter((e) => e.severity === "warning");

  if (errors.length > 0) {
    const msg = errors.map((e) => e.formattedMessage).join("\n");
    throw new Error(`Solidity compilation failed:\n${msg}`);
  }

  const compiled = {};
  for (const [fileName, fileContracts] of Object.entries(output.contracts || {})) {
    for (const [contractName, data] of Object.entries(fileContracts)) {
      compiled[contractName] = {
        contractName,
        sourceName: fileName,
        abi: data.abi,
        bytecode: "0x" + data.evm.bytecode.object,
        deployedBytecode: "0x" + data.evm.deployedBytecode.object,
      };
    }
  }

  if (writeArtifacts) {
    fs.mkdirSync(artifactsDir, { recursive: true });
    for (const [name, artifact] of Object.entries(compiled)) {
      fs.writeFileSync(
        path.join(artifactsDir, `${name}.json`),
        JSON.stringify(artifact, null, 2)
      );
    }
  }

  return { compiled, warnings: warnings.map((w) => w.formattedMessage) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const { compiled, warnings } = compileAllContracts(true);
  for (const [name, art] of Object.entries(compiled)) {
    const byteLen = (art.bytecode.length - 2) / 2;
    console.log(`[solc 0.8.28] Compiled ${name}: ${byteLen} bytes bytecode`);
  }
  if (warnings.length > 0) {
    console.warn("Warnings:\n" + warnings.join("\n"));
  } else {
    console.log("[solc 0.8.28] Zero errors, zero warnings.");
  }
}
