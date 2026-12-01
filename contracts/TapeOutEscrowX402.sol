// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ITapeOutProcessor} from "./ITapeOutProcessor.sol";

interface IERC20Minimal {
    function decimals() external view returns (uint8);
}

/**
 * @title TapeOutEscrowX402
 * @notice X Layer x402 Machine Micropayment Escrow gated by TapeOut Gate-Level Circuits
 *         and settled automatically via Proof-of-Data (PoD) Chunked SHA-256 Merkle Verification.
 * @dev    Hardened security model:
 *           1. Tenant-isolated circuits: only circuitOwner or an owner-authorized buyer may lock against a circuitId.
 *           2. Full 160-bit seller address allowlist check alongside the 16-bit circuit tag filter.
 *           3. Supports both EOA EIP-712 (low-s ECDSA) and EIP-1271 contract wallets (OKX AA).
 *           4. Strict role separation on settlement: only seller or an authorized independent arbiter (never buyer)
 *              can call submitPoDAndSettle(); buyer recovers funds on timeout after deadline + EXPIRY_GRACE_SECONDS.
 */
contract TapeOutEscrowX402 {
    uint256 public constant XLAYER_MAINNET_CHAIN_ID = 196;
    uint256 public constant XLAYER_TESTNET_CHAIN_ID = 1952;
    address public constant XLAYER_MAINNET_USDT = 0x1E4a5963aBFD975d8c9021ce480b42188849D41d;
    uint8 public constant REQUIRED_USDT_DECIMALS = 6;
    uint256 public constant DEFAULT_UNIT_QUANTUM = 10_000; // 0.010000 USDT in 6 decimals
    uint256 public constant MAX_FEE_BPS = 300; // Hard protocol cap: 3.00%
    uint256 public constant EXPIRY_GRACE_SECONDS = 3600;
    bytes4 private constant EIP1271_MAGIC_VALUE = 0x1626ba7e;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant MANDATE_LOCK_TYPEHASH =
        keccak256(
            "MandateLock(bytes32 orderId,bytes32 circuitId,address buyer,address seller,uint256 amountMicroUsdt,bytes32 expectedPodRoot,uint32 chunkCount,uint64 deadline,bytes32 expectedCircuitDigest)"
        );

    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    enum OrderState {
        NONE,
        LOCKED,
        SETTLED,
        FROZEN,
        REFUNDED
    }

    struct LockParams {
        bytes32 orderId;
        bytes32 circuitId;
        address buyer;
        address seller;
        uint256 amountMicroUsdt;
        bytes32 expectedPodRoot;
        uint32 chunkCount;
        uint64 deadline;
        bytes32 expectedCircuitDigest;
    }

    struct EscrowOrder {
        bytes32 circuitId;
        address buyer;
        address seller;
        uint256 amountMicroUsdt;
        bytes32 expectedPodRoot;
        bytes32 deliveredPodRoot;
        bytes32 circuitStateDigest;
        uint32 chunkCount;
        uint64 deadline;
        OrderState state;
        string tapeContainerUri;
    }

    address public immutable settlementToken;
    ITapeOutProcessor public immutable processor;
    uint256 public immutable unitQuantum;
    uint256 private immutable _cachedChainId;
    bytes32 private immutable _cachedDomainSeparator;

    address public governance;
    address public feeCollector;
    uint256 public protocolFeeBps;
    uint256 public totalVolumeMicroUsdt;
    uint256 public totalProtocolFeesMicroUsdt;
    uint256 public totalSettledOrders;
    uint256 public totalFrozenOrders;

    uint256 private _reentrancyLock = 1;
    mapping(bytes32 => EscrowOrder) public orders;
    mapping(address => bool) public authorizedArbiters;

    event ArbiterUpdated(address indexed arbiter, bool authorized);

    event EscrowLockedX402(
        bytes32 indexed orderId,
        bytes32 indexed circuitId,
        address indexed buyer,
        address seller,
        uint256 amountMicroUsdt,
        bytes32 expectedPodRoot,
        uint32 chunkCount,
        bytes32 circuitStateDigest
    );

    event EscrowSettledPoD(
        bytes32 indexed orderId,
        bytes32 indexed circuitId,
        bytes32 verifiedPodRoot,
        uint256 sellerPayoutMicroUsdt,
        uint256 protocolFeeMicroUsdt,
        string tapeContainerUri
    );

    event EscrowFrozenAndLatched(
        bytes32 indexed orderId,
        bytes32 indexed circuitId,
        bytes32 expectedPodRoot,
        bytes32 actualPodRoot
    );

    event EscrowRefunded(
        bytes32 indexed orderId,
        address indexed buyer,
        uint256 refundedMicroUsdt,
        OrderState previousState
    );

    error ReentrancyBlocked();
    error InvalidTokenPrecision(uint8 decimalsFound);
    error InvalidOrderParameters();
    error OrderAlreadyExists(bytes32 orderId);
    error OrderDeadlineExpired(uint64 deadline, uint256 currentTimestamp);
    error UnauthorizedCircuitBuyer(bytes32 circuitId, address buyer);
    error UnauthorizedVendorAddress(bytes32 circuitId, address seller);
    error InvalidMandateSignature();
    error CircuitLatchAlreadyTripped(bytes32 circuitId);
    error CircuitGuardrailBlocked(bytes32 circuitId, uint16 amountUnits, uint16 vendorTag);
    error CircuitStateDigestMismatch(bytes32 expectedDigest, bytes32 actualDigest);
    error InvalidOrderState(bytes32 orderId, OrderState currentState);
    error UnauthorizedSettlementCaller(address caller);
    error GracePeriodNotElapsed(uint256 unlockTimestamp);
    error TokenTransferFailed();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    constructor(
        address settlementToken_,
        address processor_,
        address feeCollector_,
        uint256 protocolFeeBps_,
        uint256 unitQuantum_
    ) {
        if (
            settlementToken_ == address(0) ||
            processor_ == address(0) ||
            feeCollector_ == address(0) ||
            protocolFeeBps_ > MAX_FEE_BPS
        ) {
            revert InvalidOrderParameters();
        }
        uint8 dec = IERC20Minimal(settlementToken_).decimals();
        if (dec != REQUIRED_USDT_DECIMALS) revert InvalidTokenPrecision(dec);

        settlementToken = settlementToken_;
        processor = ITapeOutProcessor(processor_);
        governance = msg.sender;
        feeCollector = feeCollector_;
        protocolFeeBps = protocolFeeBps_;
        unitQuantum = unitQuantum_ == 0 ? DEFAULT_UNIT_QUANTUM : unitQuantum_;

        _cachedChainId = block.chainid;
        _cachedDomainSeparator = _buildDomainSeparator();
    }

    function setArbiter(address arbiter, bool authorized) external {
        if (msg.sender != governance) revert UnauthorizedSettlementCaller(msg.sender);
        if (arbiter == address(0)) revert InvalidOrderParameters();
        authorizedArbiters[arbiter] = authorized;
        emit ArbiterUpdated(arbiter, authorized);
    }

    function domainSeparator() public view returns (bytes32) {
        if (block.chainid == _cachedChainId) {
            return _cachedDomainSeparator;
        }
        return _buildDomainSeparator();
    }

    function _buildDomainSeparator() private view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    EIP712_DOMAIN_TYPEHASH,
                    keccak256(bytes("GuardedPayTapeOutX402")),
                    keccak256(bytes("1")),
                    block.chainid,
                    address(this)
                )
            );
    }

    function hashMandateLock(LockParams calldata p) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                MANDATE_LOCK_TYPEHASH,
                p.orderId,
                p.circuitId,
                p.buyer,
                p.seller,
                p.amountMicroUsdt,
                p.expectedPodRoot,
                p.chunkCount,
                p.deadline,
                p.expectedCircuitDigest
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /**
     * @notice Step 1: Verify circuit ownership/buyer binding, full 20-byte seller allowlist,
     *                 EIP-712 / EIP-1271 Mandate, and TapeOut Gate-Level Circuit; then lock 6-decimal USDT.
     */
    function lockPaymentX402(
        LockParams calldata p,
        bytes calldata mandateSignature
    ) external nonReentrant {
        if (
            p.orderId == bytes32(0) ||
            p.buyer == address(0) ||
            p.seller == address(0) ||
            p.amountMicroUsdt == 0 ||
            p.expectedPodRoot == bytes32(0) ||
            p.chunkCount == 0 ||
            p.chunkCount > 256
        ) {
            revert InvalidOrderParameters();
        }
        if (orders[p.orderId].state != OrderState.NONE) {
            revert OrderAlreadyExists(p.orderId);
        }
        if (block.timestamp > p.deadline) {
            revert OrderDeadlineExpired(p.deadline, block.timestamp);
        }

        // 1. Tenant isolation: buyer MUST own the circuit or be explicitly authorized by circuitOwner
        {
            address ownerAddr = processor.circuitOwner(p.circuitId);
            if (p.buyer != ownerAddr && !processor.isBuyerAuthorized(p.circuitId, p.buyer)) {
                revert UnauthorizedCircuitBuyer(p.circuitId, p.buyer);
            }
        }

        // 2. Full 20-byte (160-bit) seller address gate to block 16-bit tag collision attacks
        if (!processor.isVendorAuthorized(p.circuitId, p.seller)) {
            revert UnauthorizedVendorAddress(p.circuitId, p.seller);
        }

        // 3. Verify buyer principal authorization (EOA low-s ECDSA or EIP-1271 OKX AA wallet)
        {
            bytes32 digest = hashMandateLock(p);
            address verifiedSigner = _recoverSigner(p.buyer, digest, mandateSignature);
            if (verifiedSigner == address(0) || verifiedSigner != p.buyer) {
                revert InvalidMandateSignature();
            }
        }

        // 4. Convert 6-decimal USDT into ceiling-rounded 16-bit quantum units & evaluate silicon circuit
        bytes32 actualCircuitDigest;
        {
            uint256 rawUnits = (p.amountMicroUsdt + unitQuantum - 1) / unitQuantum;
            uint16 amountUnits = rawUnits > 65535 ? 65535 : uint16(rawUnits);
            uint16 vendorTag = uint16(uint256(sha256(abi.encodePacked(p.seller))) >> 240);

            (bool allowOut, bool latchOut, bytes32 evalDigest) = processor.evaluateCircuit(
                p.circuitId,
                amountUnits,
                vendorTag,
                true
            );

            if (latchOut) {
                revert CircuitLatchAlreadyTripped(p.circuitId);
            }
            if (!allowOut) {
                revert CircuitGuardrailBlocked(p.circuitId, amountUnits, vendorTag);
            }
            if (evalDigest != p.expectedCircuitDigest) {
                revert CircuitStateDigestMismatch(p.expectedCircuitDigest, evalDigest);
            }
            actualCircuitDigest = evalDigest;
        }

        // 5. Record order & lock USDT
        orders[p.orderId] = EscrowOrder({
            circuitId: p.circuitId,
            buyer: p.buyer,
            seller: p.seller,
            amountMicroUsdt: p.amountMicroUsdt,
            expectedPodRoot: p.expectedPodRoot,
            deliveredPodRoot: bytes32(0),
            circuitStateDigest: actualCircuitDigest,
            chunkCount: p.chunkCount,
            deadline: p.deadline,
            state: OrderState.LOCKED,
            tapeContainerUri: ""
        });

        _safeTransferFrom(settlementToken, p.buyer, address(this), p.amountMicroUsdt);

        emit EscrowLockedX402(
            p.orderId,
            p.circuitId,
            p.buyer,
            p.seller,
            p.amountMicroUsdt,
            p.expectedPodRoot,
            p.chunkCount,
            actualCircuitDigest
        );
    }

    /**
     * @notice Compute canonical TapeOut Proof-of-Data (PoD) SHA-256 Binary Merkle Root over indexed shards.
     */
    function computePoDRoot(bytes32[] calldata chunkSha256s) public pure returns (bytes32) {
        uint256 n = chunkSha256s.length;
        if (n == 0 || n > 256) revert InvalidOrderParameters();

        bytes32[] memory layer = new bytes32[](n);
        for (uint32 i = 0; i < n; ++i) {
            layer[i] = sha256(abi.encodePacked(i, chunkSha256s[i]));
        }

        uint256 width = n;
        while (width > 1) {
            uint256 pairs = width >> 1;
            uint256 nextWidth = (width + 1) >> 1;
            for (uint256 j = 0; j < pairs; ++j) {
                layer[j] = sha256(abi.encodePacked(layer[j << 1], layer[(j << 1) + 1]));
            }
            if ((width & 1) == 1) {
                layer[nextWidth - 1] = layer[width - 1];
            }
            width = nextWidth;
        }
        return layer[0];
    }

    /**
     * @notice Step 2: Verify delivered PoD shard SHA-256 hashes.
     *         Restricted strictly to `o.seller` or a governance-authorized independent arbiter.
     *         Buyers are strictly forbidden from calling this function (prevents front-run self-freeze defaults).
     */
    function submitPoDAndSettle(
        bytes32 orderId,
        bytes32[] calldata chunkSha256s,
        string calldata tapeContainerUri
    ) external nonReentrant returns (bool settled) {
        EscrowOrder storage o = orders[orderId];
        if (o.state != OrderState.LOCKED) {
            revert InvalidOrderState(orderId, o.state);
        }
        if (msg.sender == o.buyer) {
            revert UnauthorizedSettlementCaller(msg.sender);
        }
        if (msg.sender != o.seller && !authorizedArbiters[msg.sender]) {
            revert UnauthorizedSettlementCaller(msg.sender);
        }
        if (block.timestamp > uint256(o.deadline) + EXPIRY_GRACE_SECONDS) {
            revert OrderDeadlineExpired(o.deadline, block.timestamp);
        }

        bytes32 actualPodRoot;
        bool countMatch = (chunkSha256s.length == o.chunkCount);
        if (countMatch && chunkSha256s.length <= 256) {
            actualPodRoot = computePoDRoot(chunkSha256s);
        } else {
            actualPodRoot = sha256(abi.encodePacked("POD_COUNT_MISMATCH", uint32(chunkSha256s.length)));
        }

        o.deliveredPodRoot = actualPodRoot;
        o.tapeContainerUri = tapeContainerUri;

        if (countMatch && actualPodRoot == o.expectedPodRoot) {
            o.state = OrderState.SETTLED;
            uint256 fee = (o.amountMicroUsdt * protocolFeeBps) / 10_000;
            uint256 sellerPayout = o.amountMicroUsdt - fee;

            unchecked {
                totalVolumeMicroUsdt += o.amountMicroUsdt;
                totalProtocolFeesMicroUsdt += fee;
                ++totalSettledOrders;
            }

            _safeTransfer(settlementToken, o.seller, sellerPayout);
            if (fee > 0) {
                _safeTransfer(settlementToken, feeCollector, fee);
            }

            emit EscrowSettledPoD(
                orderId,
                o.circuitId,
                actualPodRoot,
                sellerPayout,
                fee,
                tapeContainerUri
            );
            return true;
        } else {
            // PoD Fingerprint Mismatch: Freeze funds on-chain & physically trip Circuit LATCH!
            o.state = OrderState.FROZEN;
            unchecked { ++totalFrozenOrders; }

            processor.tripCircuitLatch(o.circuitId, actualPodRoot);

            emit EscrowFrozenAndLatched(
                orderId,
                o.circuitId,
                o.expectedPodRoot,
                actualPodRoot
            );
            return false;
        }
    }

    /**
     * @notice Buyer reclaims 100% of escrowed USDT after PoD fraud freezes an order.
     */
    function refundFrozenOrder(bytes32 orderId) external nonReentrant {
        EscrowOrder storage o = orders[orderId];
        if (o.state != OrderState.FROZEN) {
            revert InvalidOrderState(orderId, o.state);
        }
        if (msg.sender != o.buyer && msg.sender != governance) {
            revert UnauthorizedSettlementCaller(msg.sender);
        }
        OrderState prev = o.state;
        o.state = OrderState.REFUNDED;
        _safeTransfer(settlementToken, o.buyer, o.amountMicroUsdt);
        emit EscrowRefunded(orderId, o.buyer, o.amountMicroUsdt, prev);
    }

    /**
     * @notice Buyer reclaims escrowed USDT if seller fails to deliver within deadline + grace period.
     */
    function refundExpiredOrder(bytes32 orderId) external nonReentrant {
        EscrowOrder storage o = orders[orderId];
        if (o.state != OrderState.LOCKED) {
            revert InvalidOrderState(orderId, o.state);
        }
        if (msg.sender != o.buyer && msg.sender != governance) {
            revert UnauthorizedSettlementCaller(msg.sender);
        }
        uint256 unlockAt = uint256(o.deadline) + EXPIRY_GRACE_SECONDS;
        if (block.timestamp <= unlockAt) {
            revert GracePeriodNotElapsed(unlockAt);
        }
        OrderState prev = o.state;
        o.state = OrderState.REFUNDED;
        _safeTransfer(settlementToken, o.buyer, o.amountMicroUsdt);
        emit EscrowRefunded(orderId, o.buyer, o.amountMicroUsdt, prev);
    }

    function _recoverSigner(
        address expectedSigner,
        bytes32 digest,
        bytes calldata sig
    ) private view returns (address) {
        if (expectedSigner == address(0)) return address(0);

        if (expectedSigner.code.length > 0) {
            (bool ok, bytes memory ret) = expectedSigner.staticcall(
                abi.encodeWithSelector(EIP1271_MAGIC_VALUE, digest, sig)
            );
            if (ok && ret.length >= 32) {
                bytes32 word;
                assembly {
                    word := mload(add(ret, 32))
                }
                if (word == bytes32(EIP1271_MAGIC_VALUE)) {
                    return expectedSigner;
                }
            }
            return address(0);
        }

        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (r == bytes32(0) || s == bytes32(0)) return address(0);
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _safeTransfer(address token, address to, uint256 value) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSignature("transfer(address,uint256)", to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSignature("transferFrom(address,address,uint256)", from, to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) {
            revert TokenTransferFailed();
        }
    }
}
