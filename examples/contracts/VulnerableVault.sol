// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Intentionally vulnerable sample for SENTINEL detector tests and demo.
// Do not deploy.
contract VulnerableVault {
    address public owner;
    address public treasury;
    address public token;

    function initialize(address newOwner) public {
        owner = newOwner;
    }

    function setTreasury(address newTreasury) public {
        treasury = newTreasury;
    }

    function adminWithdraw(address to, uint256 amount) public {
        require(tx.origin == owner, "not owner");
        to.call{value: amount}("");
    }

    function execute(address target, bytes calldata data) public {
        target.delegatecall(data);
    }

    function kill() public {
        selfdestruct(payable(msg.sender));
    }

    function payout(uint256 amount) public {
        IERC20(token).transfer(msg.sender, amount);
    }
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}
