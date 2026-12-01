// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title XLayerStandardUSDT6
 * @notice Standard 6-decimal ERC-20 settlement token matching X Layer canonical USDT precision
 *         for local deterministic EVM verification suites.
 */
contract XLayerStandardUSDT6 {
    string public constant name = "Tether USD (X Layer 6-Dec)";
    string public constant symbol = "USDT";
    uint8 public constant decimals = 6;

    uint256 public totalSupply;
    address public immutable issuer;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error InsufficientBalance(uint256 available, uint256 required);
    error InsufficientAllowance(uint256 available, uint256 required);
    error OnlyIssuer();

    constructor() {
        issuer = msg.sender;
    }

    function mint(address to, uint256 amountMicroUsdt) external {
        if (msg.sender != issuer) revert OnlyIssuer();
        totalSupply += amountMicroUsdt;
        balanceOf[to] += amountMicroUsdt;
        emit Transfer(address(0), to, amountMicroUsdt);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 bal = balanceOf[msg.sender];
        if (bal < amount) revert InsufficientBalance(bal, amount);
        unchecked {
            balanceOf[msg.sender] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < amount) revert InsufficientAllowance(allowed, amount);
            unchecked { allowance[from][msg.sender] = allowed - amount; }
        }
        uint256 bal = balanceOf[from];
        if (bal < amount) revert InsufficientBalance(bal, amount);
        unchecked {
            balanceOf[from] = bal - amount;
            balanceOf[to] += amount;
        }
        emit Transfer(from, to, amount);
        return true;
    }
}
