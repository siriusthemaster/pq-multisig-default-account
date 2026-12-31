// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Domain hashes and encodings shared with the Rust SDK.
library PqBindings {
    uint8 internal constant ALG_LEANSPHINCS = 0;
    uint8 internal constant ALG_SLH_DSA = 1;
    uint8 internal constant ALG_ML_DSA = 2;
    uint8 internal constant THRESHOLD = 2;

    address internal constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    function commitDomain() internal pure returns (bytes32) {
        return keccak256("pqms.commitment.v1");
    }

    function boundDomain() internal pure returns (bytes32) {
        return keccak256("pqms.bound.v1");
    }

    function sighashDomain() internal pure returns (bytes32) {
        return keccak256("pqms.frame-sighash.v1");
    }

    function commitment(bytes memory leanPk, bytes memory slhPk, bytes memory mlPk) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(commitDomain(), THRESHOLD, ALG_LEANSPHINCS, leanPk, ALG_SLH_DSA, slhPk, ALG_ML_DSA, mlPk)
        );
    }

    function boundMessage(uint256 chainId, address account, uint256 nonce, bytes32 sighash)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(boundDomain(), chainId, account, nonce, sighash));
    }

    function frameSighash(uint256 chainId, uint256 nonce, address sender, uint256 maxFee, bytes memory callData)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(sighashDomain(), chainId, nonce, sender, maxFee, keccak256(callData)));
    }

    function memberId(uint8 alg, bytes memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(alg, pk));
    }

    /// @dev Simplified initcode, not the draft PR #13025 de-novo initcode.
    ///      PUSH20 authenticator; POP; PUSH32 id; POP; RETURN empty.
    ///      The CREATE2 address uses the draft factory and salt 0 with this simplified initcode.
    function initcode(address authenticator, bytes32 id) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"73", authenticator, hex"50", hex"7f", id, hex"50", hex"60006000f3");
    }

    function create2Address(address authenticator, bytes32 id) internal pure returns (address) {
        bytes32 codeHash = keccak256(initcode(authenticator, id));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), FACTORY, bytes32(0), codeHash)))));
    }
}
