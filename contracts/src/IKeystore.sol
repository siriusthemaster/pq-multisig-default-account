// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id);
}

interface IKeystore {
    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);
    function addSigner(bytes32 id, bytes12 config, address authenticator) external;
}
