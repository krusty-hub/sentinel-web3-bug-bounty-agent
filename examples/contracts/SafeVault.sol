// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Hardened counterpart used to check detector false positives.
contract SafeVault {
    address public owner;
    address public treasury;
    bool private initialized;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    modifier initializer() {
        require(!initialized, "already initialized");
        initialized = true;
        _;
    }

    function initialize(address newOwner) public initializer {
        require(newOwner != address(0), "zero address");
        owner = newOwner;
    }

    function setTreasury(address newTreasury) public onlyOwner {
        require(newTreasury != address(0), "zero address");
        treasury = newTreasury;
    }

    function adminWithdraw(address to, uint256 amount) public onlyOwner {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "transfer failed");
    }

    function payout(address token, uint256 amount) public onlyOwner {
        SafeERC20.safeTransfer(token, msg.sender, amount);
    }
}

library SafeERC20 {
    function safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSignature("transfer(address,uint256)", to, amount)
        );
        require(ok && (data.length == 0 || abi.decode(data, (bool))), "transfer failed");
    }
}
