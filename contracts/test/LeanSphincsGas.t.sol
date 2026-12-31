// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILeanSphincs} from "../src/ILeanSphincs.sol";

/// @notice Measures the vendored leanSPHINCS EVM verifier when a vector file is present.
contract LeanSphincsGasTest is Test {
    function test_measureLeanSphincsVerifyGas() public {
        string memory hexPath = "bytecode/leansphincs.hex";
        string memory vecPath = "../docs/lean-vector.json";
        if (!vm.exists(vecPath)) {
            emit log("skip: docs/lean-vector.json missing");
            return;
        }
        bytes memory runtime = vm.parseBytes(vm.readFile(hexPath));
        address verifier = address(0x51);
        vm.etch(verifier, runtime);

        string memory json = vm.readFile(vecPath);
        bytes memory pk = vm.parseJsonBytes(json, ".lean_pk");
        bytes memory message = vm.parseJsonBytes(json, ".lean_message");
        bytes memory sig = vm.parseJsonBytes(json, ".lean_sig");

        uint256 before = gasleft();
        bool ok = ILeanSphincs(verifier).verify(pk, message, sig);
        uint256 used = before - gasleft();
        assertTrue(ok);
        emit log_named_uint("leanSPHINCS verify gas", used);
    }
}
