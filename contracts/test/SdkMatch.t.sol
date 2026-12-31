// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PqBindings} from "../src/PqBindings.sol";

/// @notice Checks that Solidity encodings match the SDK vector in docs/lean-vector.json.
contract SdkMatchTest is Test {
    function test_commitmentAndBoundMatchSdkVector() public view {
        string memory path = "../docs/lean-vector.json";
        string memory json = vm.readFile(path);
        bytes memory leanPk = vm.parseJsonBytes(json, ".lean_pk");
        bytes memory slhPk = vm.parseJsonBytes(json, ".slh_pk");
        bytes memory mlPk = vm.parseJsonBytes(json, ".ml_pk");
        bytes32 commitment = vm.parseJsonBytes32(json, ".commitment");
        bytes32 sighash = vm.parseJsonBytes32(json, ".sighash");
        bytes32 bound = vm.parseJsonBytes32(json, ".bound");
        address account = address(bytes20(vm.parseJsonBytes(json, ".account")));
        uint256 chainId = vm.parseJsonUint(json, ".chain_id");
        uint256 nonce = vm.parseJsonUint(json, ".nonce");

        assertEq(PqBindings.commitment(leanPk, slhPk, mlPk), commitment);
        assertEq(PqBindings.boundMessage(chainId, account, nonce, sighash), bound);
        assertEq(PqBindings.frameSighash(chainId, nonce, account, 1, bytes("pqms")), sighash);

        address auth = address(0x1111111111111111111111111111111111111111);
        address derived = PqBindings.create2Address(auth, commitment);
        assertTrue(derived != address(0));
    }
}
