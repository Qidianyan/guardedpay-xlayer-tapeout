// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ITapeOutProcessor} from "./ITapeOutProcessor.sol";

interface IERC20Minimal {
    function decimals() external view returns (uint8);
}

/**
 * @title TapeOutEscrowX402
 * @notice X Layer x402 Machine Micropayment Escrow gated by TapeOut Gate-Level Circuits
 *         and settled automatically via Proof-of-Data (PoD) Chunked SHA-256 Merkle Verification.
 * @dev    Native support for X Layer Mainnet (Chain ID 196, USDT 0x1E4a5963aBFD975d8c9021ce480b42188849D41d)
 *         and X Layer Testnet (Chain ID 1952) using 6-decimal USDT precision.
 */
contract TapeOutEscrowX402 {
    uint256 public constant XLAYER_MAINNET_CHAIN_ID = 196;
    uint256 public constant XLAYER_TESTNET_CHAIN_ID = 1952;
    address public constant XLAYER_MAINNET_USDT = 0x1E4a5963aBFD975d8c9021ce480b42188849D41d;
    uint8 public constant REQUIRED_USDT_DECIMALS = 6;
    uint256 public constant DEFAULT_UNIT_QUANTUM = 10_000; // 0.010000 USDT in 6 decimals
    uint256 public constant MAX_FEE_BPS = 300; // Hard protocol cap: 3.00%
    uint256 public constant EXPIRY_GRACE_SECONDS = 3600;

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
     * @notice Step 1: Verify EIP-712 Mandate + Execute TapeOut Gate-Level Circuit + Lock 6-decimal USDT.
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

        // 1. Verify buyer principal EIP-712 authorization
        {
            bytes32 digest = hashMandateLock(p);
            address recovered = _recoverSigner(digest, mandateSignature);
            if (recovered == address(0) || recovered != p.buyer) {
                revert InvalidMandateSignature();
            }
        }

        // 2. Convert 6-decimal USDT into ceiling-rounded 16-bit quantum units & evaluate circuit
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

        // 4. Record order & lock USDT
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
     *         - Exact match => Auto-releases 99.5% USDT to seller + 0.5% protocol fee.
     *         - Mismatch    => Freezes order on-chain AND trips the TapeOut SR_LATCH hardware circuit breaker!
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
        if (msg.sender != o.seller && msg.sender != o.buyer && msg.sender != governance) {
            revert UnauthorizedSettlementCaller(msg.sender);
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
        uint256 unlockAt = uint256(o.deadline) + EXPIRY_GRACE_SECONDS;
        if (block.timestamp <= unlockAt) {
            revert GracePeriodNotElapsed(unlockAt);
        }
        OrderState prev = o.state;
        o.state = OrderState.REFUNDED;
        _safeTransfer(settlementToken, o.buyer, o.amountMicroUsdt);
        emit EscrowRefunded(orderId, o.buyer, o.amountMicroUsdt, prev);
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) private pure returns (address) {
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
