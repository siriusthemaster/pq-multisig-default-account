// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IKeystore} from "./IKeystore.sol";
import {PqBindings} from "./PqBindings.sol";
import {IAggregateVerifier} from "./MockVerifiers.sol";

/// @notice Model of the EIP-8141 default-account VERIFY path for a keyed account.
/// @dev Native default code is not EVM code. This contract stands in for that path in Foundry.
///      It binds chain id, account and nonce, asks the Keystore, and records APPROVE.
///      The aggregate verifier is immutable and is never taken from calldata.
contract DefaultAccountVerify {
    IKeystore public immutable keystore;
    IAggregateVerifier public immutable aggregateVerifier;
    mapping(address account => uint256) public nonce;
    mapping(address account => bool) public approved;
    mapping(address account => bytes32) public lastSighash;

    error NotAuthorized();
    error BadScope();

    event Approved(address indexed account, uint256 nonce, bytes32 sighash);

    constructor(IKeystore keystore_, address aggregateVerifier_) {
        keystore = keystore_;
        aggregateVerifier = IAggregateVerifier(aggregateVerifier_);
    }

    /// @param auth authenticator (20 bytes) || abi.encode(threshold, members)
    function verify(address account, bytes32 sighash, bytes calldata auth) external returns (bool) {
        uint256 n = nonce[account];
        bytes32 bound = PqBindings.boundMessage(block.chainid, account, n, sighash);
        (bytes32 id, bytes12 config) = keystore.authenticate(account, bound, auth);
        if (id == 0 || config != bytes12(0)) revert NotAuthorized();
        nonce[account] = n + 1;
        approved[account] = true;
        lastSighash[account] = sighash;
        emit Approved(account, n, sighash);
        return true;
    }

    /// @notice Aggregated path model: one proof object is checked by the pinned verifier.
    /// @dev The proof bytes are the native aggregate encoding from the SDK. This is not a STARK verifier.
    function verifyAggregate(address account, bytes32 sighash, bytes calldata proof) external returns (bool) {
        if (address(aggregateVerifier) == address(0)) revert NotAuthorized();
        uint256 n = nonce[account];
        bytes32 id = aggregateVerifier.commitment();
        (bytes12 config, address authenticator) = keystore.signer(account, id);
        if (id == 0 || authenticator == address(0) || config != bytes12(0)) revert NotAuthorized();
        if (!aggregateVerifier.verifyAggregate(account, block.chainid, n, sighash, proof)) {
            revert NotAuthorized();
        }
        nonce[account] = n + 1;
        approved[account] = true;
        lastSighash[account] = sighash;
        emit Approved(account, n, sighash);
        return true;
    }
}
