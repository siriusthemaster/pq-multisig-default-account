// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IAuthenticator, IKeystore} from "./IKeystore.sol";

/// @notice Research model of the EIP-8571 Keystore row layout.
/// @dev Not the canonical Keystore. Rows are id | config | authenticator.
contract Keystore is IKeystore {
    struct Row {
        address authenticator;
        bytes12 config;
    }

    mapping(bytes32 id => mapping(address account => Row)) private _rows;
    mapping(address account => uint256) public rowCount;

    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(bytes32 id);

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (hash == 0 || auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticate, (hash, auth[20:])));
    }

    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticateTransaction, (auth[20:])));
    }

    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    function addSigner(bytes32 id, bytes12 config, address authenticator) external {
        if (id == 0 || authenticator == address(0)) revert InvalidKey(authenticator, id);
        Row storage row = _rows[id][msg.sender];
        if (row.authenticator != address(0)) revert DuplicateSigner(id);
        row.authenticator = authenticator;
        row.config = config;
        rowCount[msg.sender] += 1;
    }

    function _lookUp(address account, bytes calldata auth, bytes memory question)
        private
        view
        returns (bytes32 id, bytes12 config)
    {
        address authenticator = address(bytes20(auth[:20]));
        id = _word(authenticator, question);
        Row storage row = _rows[id][account];
        if (id == 0 || row.authenticator != authenticator) return (0, 0);
        config = row.config;
    }

    function _word(address target, bytes memory input) private view returns (bytes32 word) {
        assembly ("memory-safe") {
            let ok := staticcall(gas(), target, add(input, 0x20), mload(input), 0, 0x20)
            if and(ok, eq(returndatasize(), 0x20)) { word := mload(0) }
        }
    }
}
