// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title ITapeOutProcessorFactory
 * @notice Official TAP-02 / TAP-10 TapeOut ProcessorFactory interface on OKX X Layer (Chain ID 196).
 *         Canonical X Layer Mainnet proxy: 0x1f09DAeFA827f02CBb40967cc91b259763760761
 */
interface ITapeOutProcessorFactory {
    function cpuCount() external view returns (uint256);

    function cpuAt(uint256 index) external view returns (address);

    function isCPU(address cpu) external view returns (bool);
}

/**
 * @title ITapeOutTAP02Processor
 * @notice Official TAP-02 read-only processor interface exposed by TapeOut Factory CPUs.
 */
interface ITapeOutTAP02Processor {
    function nextId() external view returns (uint256);

    function circuitInfo(
        uint256 id
    ) external view returns (uint32 nIn, uint32 nOut, uint32 nState, uint32 gateCount);

    function netlist(uint256 id) external view returns (bytes memory);

    function eval(uint256 id, bytes calldata inputs) external view returns (bytes memory);

    function step(
        uint256 id,
        bytes calldata state,
        bytes calldata inputs
    ) external view returns (bytes memory newState, bytes memory outputs);

    function ownerOf(uint256 tokenId) external view returns (address);
}

/**
 * @title ITapeOutSiteRegistry
 * @notice Official TAP-10 DeWEB SiteRegistry interface on OKX X Layer (Chain ID 196).
 *         Canonical X Layer Mainnet proxy: 0xd6EFb7adCc9c83dC4924Ad56f6a8E4e969b9ADB6
 */
interface ITapeOutSiteRegistry {
    function fileInfo(
        address container,
        string calldata path
    )
        external
        view
        returns (
            uint32 size,
            string memory contentType,
            bytes32 sha256Hash,
            uint40 updatedAt,
            uint256 chunkCount
        );

    function isOpenedContainer(address container) external view returns (bool);
}

/**
 * @title ITapeOutDeWEBHub
 * @notice Official TAP-10 / TAP-11 DeWEB Hub interface on OKX X Layer (Chain ID 196).
 *         Canonical X Layer Mainnet proxy: 0xe61A9C7213a6Aa616C246a2B569e555B417b25ee
 */
interface ITapeOutDeWEBHub {
    function MAX_PAYLOAD() external view returns (uint256);

    function inboxCount(bytes32 to) external view returns (uint256);

    function accountOf(address circuits, uint256 tokenId) external view returns (address);
}
