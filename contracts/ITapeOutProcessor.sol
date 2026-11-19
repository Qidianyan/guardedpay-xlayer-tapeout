// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title ITapeOutProcessor
 * @notice Interface for X Layer TapeOut Gate-Level Circuit Processor & SR-LATCH Fuse Controller.
 */
interface ITapeOutProcessor {
    event CircuitEtched(
        bytes32 indexed circuitId,
        uint256 indexed tokenId,
        address indexed owner,
        address escrowOperator,
        uint16 nandCount,
        uint16 latchCount
    );

    event CircuitLatchTripped(
        bytes32 indexed circuitId,
        address indexed caller,
        bytes32 reasonDigest
    );

    event CircuitLatchReset(
        bytes32 indexed circuitId,
        address indexed owner
    );

    function evaluateCircuit(
        bytes32 circuitId,
        uint16 amountUnits,
        uint16 vendorTag,
        bool mandateValid
    ) external view returns (bool allowOut, bool latchOut, bytes32 stateDigest);

    function tripCircuitLatch(bytes32 circuitId, bytes32 reasonDigest) external;

    function resetCircuitLatch(bytes32 circuitId) external;

    function isLatchTripped(bytes32 circuitId) external view returns (bool);

    function circuitOwner(bytes32 circuitId) external view returns (address);
}
