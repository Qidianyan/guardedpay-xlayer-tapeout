// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ITapeOutProcessor} from "./ITapeOutProcessor.sol";
import {
    ITapeOutProcessorFactory,
    ITapeOutSiteRegistry,
    ITapeOutDeWEBHub
} from "./ITapeOutEcosystem.sol";

/**
 * @title TapeOutCircuitProcessor
 * @notice Executes packed `TAP-Circuit-v1` gate-level NAND + SR_LATCH netlists on X Layer
 *         with owner+salt-bound Circuit IDs, full 20-byte vendor allowlists, and buyer bindings.
 * @dev    Every circuit maps 512 wires onto two 256-bit EVM words (`wires0`, `wires1`)
 *         and commits the complete post-evaluation silicon state via SHA-256 precompile (0x02).
 *         Anchored to canonical X Layer Mainnet (196) TapeOut contracts:
 *           - ProcessorFactory: 0x1f09DAeFA827f02CBb40967cc91b259763760761
 *           - SiteRegistry    : 0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6
 *           - DeWEB Hub       : 0xe61A9C7213a6Aa616C246a2B569e555B417b25ee
 */
contract TapeOutCircuitProcessor is ITapeOutProcessor {
    uint32 public constant MAGIC_TAPC = 0x54415043; // "TAPC"
    uint16 public constant VERSION_V1 = 1;
    uint16 public constant MAX_WIRES = 512;
    uint256 public constant MAX_VENDORS_PER_CIRCUIT = 64;

    // TapeOut ERC-1155 Primitive Gate Token IDs
    uint256 public constant NAND_GATE_TOKEN_ID = 1;
    uint256 public constant LATCH_GATE_TOKEN_ID = 2;

    // Canonical OKX X Layer (Chain ID 196) TapeOut Protocol Contracts (TAP-02 / TAP-10 / TAP-11)
    address public constant XLAYER_TAPEOUT_PROCESSOR_FACTORY = 0x1f09DAeFA827f02CBb40967cc91b259763760761;
    address public constant XLAYER_TAPEOUT_SITE_REGISTRY = 0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6;
    address public constant XLAYER_TAPEOUT_DEWEB_HUB = 0xe61A9C7213a6Aa616C246a2B569e555B417b25ee;

    string public constant name = "TapeOut GuardedPay Silicon Circuit";
    string public constant symbol = "TAP-FUSE";

    struct CircuitContainer {
        uint256 tokenId;
        address owner;
        address escrowOperator;
        uint16 gateCount;
        uint16 nandCount;
        uint16 latchCount;
        uint16 allowWire;
        uint16 latchWire;
        bool latchTripped;
        bytes32 lastTripReason;
        bytes32 bytecodeSha256;
        bytes32 salt;
        bytes bytecode;
    }

    uint256 public totalCircuits;
    mapping(bytes32 => CircuitContainer) private _circuits;
    mapping(bytes32 => mapping(address => bool)) private _authorizedBuyers;
    mapping(bytes32 => mapping(address => bool)) private _authorizedVendors;
    mapping(uint256 => bytes32) public circuitIdOfToken;
    mapping(uint256 => address) public ownerOf;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event EscrowOperatorUpdated(bytes32 indexed circuitId, address indexed newOperator);

    error InvalidBytecodeHeader();
    error InvalidBytecodeLength();
    error InvalidGateInstruction(uint256 gateIndex);
    error CircuitAlreadyRegistered(bytes32 circuitId);
    error CircuitNotFound(bytes32 circuitId);
    error UnauthorizedCircuitCaller(address caller);
    error InvalidVendorAllowlist();
    error InvalidZeroAddress();

    /**
     * @notice Compute anti-front-running Circuit ID bound to registrant address, salt, and SHA-256(bytecode).
     */
    function computeCircuitId(
        address owner,
        bytes32 salt,
        bytes calldata bytecode
    ) external pure returns (bytes32) {
        return keccak256(abi.encode(owner, salt, sha256(bytecode)));
    }

    /**
     * @notice Etch (register) a compiled gate-level netlist as an ERC-721 Circuit Container.
     * @dev    `circuitId = keccak256(abi.encode(msg.sender, salt, sha256(bytecode)))` prevents
     *         mempool front-running hijacks of public bytecodes. Requires explicit 20-byte seller allowlist.
     */
    function registerCircuit(
        bytes calldata bytecode,
        address escrowOperator,
        bytes32 salt,
        address authorizedBuyer,
        address[] calldata authorizedVendors
    ) external returns (bytes32 circuitId, uint256 tokenId) {
        if (authorizedVendors.length == 0 || authorizedVendors.length > MAX_VENDORS_PER_CIRCUIT) {
            revert InvalidVendorAllowlist();
        }

        bytes32 bytecodeHash = sha256(bytecode);
        circuitId = keccak256(abi.encode(msg.sender, salt, bytecodeHash));
        if (_circuits[circuitId].tokenId != 0) revert CircuitAlreadyRegistered(circuitId);

        (uint16 nandCount, uint16 latchCount) = _storeCircuit(
            circuitId,
            bytecode,
            escrowOperator,
            bytecodeHash,
            salt
        );

        tokenId = ++totalCircuits;
        _circuits[circuitId].tokenId = tokenId;

        _authorizedBuyers[circuitId][msg.sender] = true;
        emit AuthorizedBuyerUpdated(circuitId, msg.sender, true);
        if (authorizedBuyer != address(0) && authorizedBuyer != msg.sender) {
            _authorizedBuyers[circuitId][authorizedBuyer] = true;
            emit AuthorizedBuyerUpdated(circuitId, authorizedBuyer, true);
        }

        for (uint256 i = 0; i < authorizedVendors.length; ++i) {
            address vendor = authorizedVendors[i];
            if (vendor == address(0)) revert InvalidZeroAddress();
            _authorizedVendors[circuitId][vendor] = true;
            emit VendorAllowlistUpdated(circuitId, vendor, true);
        }

        circuitIdOfToken[tokenId] = circuitId;
        ownerOf[tokenId] = msg.sender;
        unchecked { ++balanceOf[msg.sender]; }

        emit Transfer(address(0), msg.sender, tokenId);
        emit CircuitEtched(circuitId, tokenId, msg.sender, escrowOperator, nandCount, latchCount);
    }

    function _storeCircuit(
        bytes32 circuitId,
        bytes calldata bytecode,
        address escrowOperator,
        bytes32 bytecodeHash,
        bytes32 salt
    ) private returns (uint16 nandCount, uint16 latchCount) {
        if (bytecode.length < 12) revert InvalidBytecodeHeader();

        uint32 magic = _readCalldataU32(bytecode, 0);
        uint16 version = (uint16(uint8(bytecode[4])) << 8) | uint16(uint8(bytecode[5]));
        uint16 gateCount = (uint16(uint8(bytecode[6])) << 8) | uint16(uint8(bytecode[7]));
        uint16 allowWire = (uint16(uint8(bytecode[8])) << 8) | uint16(uint8(bytecode[9]));
        uint16 latchWire = (uint16(uint8(bytecode[10])) << 8) | uint16(uint8(bytecode[11]));

        if (magic != MAGIC_TAPC || version != VERSION_V1) revert InvalidBytecodeHeader();
        if (gateCount == 0 || allowWire >= MAX_WIRES || latchWire >= MAX_WIRES) {
            revert InvalidBytecodeHeader();
        }
        if (bytecode.length != 12 + uint256(gateCount) * 4) revert InvalidBytecodeLength();

        (nandCount, latchCount) = _validateAndCountGates(bytecode, gateCount);

        CircuitContainer storage c = _circuits[circuitId];
        c.owner = msg.sender;
        c.escrowOperator = escrowOperator;
        c.gateCount = gateCount;
        c.nandCount = nandCount;
        c.latchCount = latchCount;
        c.allowWire = allowWire;
        c.latchWire = latchWire;
        c.bytecodeSha256 = bytecodeHash;
        c.salt = salt;
        c.bytecode = bytecode;
    }

    function setEscrowOperator(bytes32 circuitId, address newOperator) external {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        if (msg.sender != c.owner) revert UnauthorizedCircuitCaller(msg.sender);
        c.escrowOperator = newOperator;
        emit EscrowOperatorUpdated(circuitId, newOperator);
    }

    function setAuthorizedBuyer(bytes32 circuitId, address buyer, bool allowed) external {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        if (msg.sender != c.owner) revert UnauthorizedCircuitCaller(msg.sender);
        if (buyer == address(0)) revert InvalidZeroAddress();
        _authorizedBuyers[circuitId][buyer] = allowed;
        emit AuthorizedBuyerUpdated(circuitId, buyer, allowed);
    }

    function setAuthorizedVendor(bytes32 circuitId, address vendor, bool allowed) external {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        if (msg.sender != c.owner) revert UnauthorizedCircuitCaller(msg.sender);
        if (vendor == address(0)) revert InvalidZeroAddress();
        _authorizedVendors[circuitId][vendor] = allowed;
        emit VendorAllowlistUpdated(circuitId, vendor, allowed);
    }

    /**
     * @notice Read-only check against canonical X Layer TapeOut Mainnet infrastructure when deployed on Chain ID 196.
     */
    function queryLiveTapeOutEcosystem()
        external
        view
        returns (uint256 factoryCpuCount, uint256 dewebMaxPayload, bool siteRegistryDeployed)
    {
        if (XLAYER_TAPEOUT_PROCESSOR_FACTORY.code.length > 0) {
            factoryCpuCount = ITapeOutProcessorFactory(XLAYER_TAPEOUT_PROCESSOR_FACTORY).cpuCount();
        }
        if (XLAYER_TAPEOUT_DEWEB_HUB.code.length > 0) {
            dewebMaxPayload = ITapeOutDeWEBHub(XLAYER_TAPEOUT_DEWEB_HUB).MAX_PAYLOAD();
        }
        siteRegistryDeployed = XLAYER_TAPEOUT_SITE_REGISTRY.code.length > 0;
    }

    /**
     * @notice Deterministically evaluate all NAND and SR_LATCH gates in the circuit container.
     */
    function evaluateCircuit(
        bytes32 circuitId,
        uint16 amountUnits,
        uint16 vendorTag,
        bool mandateValid
    ) external view override returns (bool allowOut, bool latchOut, bytes32 stateDigest) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);

        uint256 wires0;
        uint256 wires1 = 0;

        {
            uint256 latchBit = c.latchTripped ? 1 : 0;
            wires0 = (uint256(1) << 1)
                | (uint256(amountUnits) << 2)
                | (uint256(vendorTag) << 18)
                | ((mandateValid ? uint256(1) : uint256(0)) << 34)
                | (latchBit << 35);

            bytes memory raw = c.bytecode;
            uint256 gateCount = c.gateCount;

            unchecked {
                for (uint256 i = 0; i < gateCount; ++i) {
                    uint256 pos = 12 + (i << 2);
                    uint32 inst = (uint32(uint8(raw[pos])) << 24)
                        | (uint32(uint8(raw[pos + 1])) << 16)
                        | (uint32(uint8(raw[pos + 2])) << 8)
                        | uint32(uint8(raw[pos + 3]));

                    uint256 op = (inst >> 30) & 0x3;
                    uint256 outW = (inst >> 20) & 0x3FF;
                    uint256 inA = (inst >> 10) & 0x3FF;
                    uint256 inB = inst & 0x3FF;

                    uint256 va = inA < 256 ? ((wires0 >> inA) & 1) : ((wires1 >> (inA - 256)) & 1);
                    uint256 vb = inB < 256 ? ((wires0 >> inB) & 1) : ((wires1 >> (inB - 256)) & 1);

                    uint256 vOut = op == 0 ? ((~(va & vb)) & 1) : (((va | latchBit) & vb) & 1);

                    if (outW < 256) {
                        if (vOut == 1) {
                            wires0 |= (uint256(1) << outW);
                        } else {
                            wires0 &= ~(uint256(1) << outW);
                        }
                    } else {
                        uint256 shift = outW - 256;
                        if (vOut == 1) {
                            wires1 |= (uint256(1) << shift);
                        } else {
                            wires1 &= ~(uint256(1) << shift);
                        }
                    }
                }
            }
        }

        {
            uint16 aWire = c.allowWire;
            uint16 lWire = c.latchWire;
            allowOut = (aWire < 256 ? ((wires0 >> aWire) & 1) : ((wires1 >> (aWire - 256)) & 1)) == 1;
            latchOut = (lWire < 256 ? ((wires0 >> lWire) & 1) : ((wires1 >> (lWire - 256)) & 1)) == 1;
        }

        stateDigest = sha256(
            abi.encodePacked(
                circuitId,
                wires0,
                wires1,
                allowOut ? uint8(1) : uint8(0),
                latchOut ? uint8(1) : uint8(0)
            )
        );
    }

    /**
     * @notice Trip the hardware SR_LATCH circuit breaker (invoked on PoD SHA-256 mismatch or owner kill-switch).
     */
    function tripCircuitLatch(bytes32 circuitId, bytes32 reasonDigest) external override {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        if (msg.sender != c.owner && msg.sender != c.escrowOperator) {
            revert UnauthorizedCircuitCaller(msg.sender);
        }
        c.latchTripped = true;
        c.lastTripReason = reasonDigest;
        emit CircuitLatchTripped(circuitId, msg.sender, reasonDigest);
    }

    /**
     * @notice Reset a tripped SR_LATCH fuse. Restricted strictly to the human Circuit NFT owner.
     */
    function resetCircuitLatch(bytes32 circuitId) external override {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        if (msg.sender != c.owner) revert UnauthorizedCircuitCaller(msg.sender);
        c.latchTripped = false;
        c.lastTripReason = bytes32(0);
        emit CircuitLatchReset(circuitId, msg.sender);
    }

    function isLatchTripped(bytes32 circuitId) external view override returns (bool) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return c.latchTripped;
    }

    function circuitOwner(bytes32 circuitId) external view override returns (address) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return c.owner;
    }

    function isBuyerAuthorized(bytes32 circuitId, address buyer) external view override returns (bool) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return buyer == c.owner || _authorizedBuyers[circuitId][buyer];
    }

    function isVendorAuthorized(bytes32 circuitId, address vendor) external view override returns (bool) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return _authorizedVendors[circuitId][vendor];
    }

    function bytecodeSha256(bytes32 circuitId) external view override returns (bytes32) {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return c.bytecodeSha256;
    }

    function getCircuitMetadata(
        bytes32 circuitId
    )
        external
        view
        returns (
            uint256 tokenId,
            address owner,
            address escrowOperator,
            uint16 gateCount,
            uint16 nandCount,
            uint16 latchCount,
            bool latchTripped,
            bytes32 lastTripReason
        )
    {
        CircuitContainer storage c = _circuits[circuitId];
        if (c.tokenId == 0) revert CircuitNotFound(circuitId);
        return (
            c.tokenId,
            c.owner,
            c.escrowOperator,
            c.gateCount,
            c.nandCount,
            c.latchCount,
            c.latchTripped,
            c.lastTripReason
        );
    }

    function _readCalldataU32(bytes calldata data, uint256 pos) private pure returns (uint32) {
        return (uint32(uint8(data[pos])) << 24)
            | (uint32(uint8(data[pos + 1])) << 16)
            | (uint32(uint8(data[pos + 2])) << 8)
            | uint32(uint8(data[pos + 3]));
    }

    function _validateAndCountGates(
        bytes calldata bytecode,
        uint16 gateCount
    ) private pure returns (uint16 nandCount, uint16 latchCount) {
        for (uint256 i = 0; i < gateCount; ++i) {
            uint32 inst = _readCalldataU32(bytecode, 12 + (i << 2));
            uint256 op = (inst >> 30) & 0x3;
            uint256 outW = (inst >> 20) & 0x3FF;
            uint256 inA = (inst >> 10) & 0x3FF;
            uint256 inB = inst & 0x3FF;
            if (op > 1 || outW < 40 || outW >= MAX_WIRES || inA >= MAX_WIRES || inB >= MAX_WIRES) {
                revert InvalidGateInstruction(i);
            }
            if (op == 0) {
                unchecked { ++nandCount; }
            } else {
                unchecked { ++latchCount; }
            }
        }
    }
}
