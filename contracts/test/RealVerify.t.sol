// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "../src/Keystore.sol";
import {PqMultisigAuthenticator} from "../src/PqMultisigAuthenticator.sol";
import {DefaultAccountVerify} from "../src/DefaultAccountVerify.sol";
import {RealPqVerifier} from "../src/RealPqVerifier.sol";
import {PqBindings} from "../src/PqBindings.sol";
import {ILeanSphincs} from "../src/ILeanSphincs.sol";

/// @notice Foundry VERIFY model wired to the real EVM verifiers and the SDK vector.
contract RealVerifyTest is Test {
    address constant LEAN = address(0x51);
    address constant SLH = address(0x52);
    address constant ML = address(0x53);
    address constant ML_REG = address(0x54);
    address constant ML_STANDALONE = address(0x55);
    address constant FORWARD2 = 0x378B1A8Cb95120513d57b6ebe8a6BEa4651b6ef3;
    address constant MATRIX3 = 0xB14402f07A897109776c2b40042De73d8d5635E3;

    Keystore keystore;
    RealPqVerifier registered;
    RealPqVerifier standalone;
    PqMultisigAuthenticator authRegistered;
    PqMultisigAuthenticator authStandalone;
    DefaultAccountVerify modelRegistered;
    DefaultAccountVerify modelStandalone;

    address account;
    bytes32 sighash;
    bytes32 boundMsg;
    bytes32 commitment;
    bytes leanPk;
    bytes slhPk;
    bytes mlPk;
    bytes leanSig;
    bytes slhSig;
    bytes mlSig;
    bytes mlJunctions;

    function setUp() public {
        string memory json = vm.readFile("../docs/lean-vector.json");
        account = address(bytes20(vm.parseJsonBytes(json, ".account")));
        sighash = vm.parseJsonBytes32(json, ".sighash");
        boundMsg = vm.parseJsonBytes32(json, ".bound");
        commitment = vm.parseJsonBytes32(json, ".commitment");
        leanPk = vm.parseJsonBytes(json, ".lean_pk");
        slhPk = vm.parseJsonBytes(json, ".slh_pk");
        mlPk = vm.parseJsonBytes(json, ".ml_pk");
        leanSig = vm.parseJsonBytes(json, ".lean_sig");
        slhSig = vm.parseJsonBytes(json, ".slh_sig");
        mlSig = vm.parseJsonBytes(json, ".ml_sig");
        mlJunctions = vm.parseJsonBytes(json, ".ml_junctions");

        vm.chainId(vm.parseJsonUint(json, ".chain_id"));

        _etch(LEAN, "bytecode/leansphincs.hex");
        _etch(SLH, "bytecode/SLHDSA128s.hex");
        _etch(ML, "bytecode/MLDSA44.hex");
        _etch(ML_REG, "bytecode/MLDSA44Register.hex");
        _etch(ML_STANDALONE, "bytecode/MLDSA44Standalone.hex");
        _etch(FORWARD2, "bytecode/MLDSAForward2.hex");
        _etch(MATRIX3, "bytecode/MLDSA44Matrix3.hex");

        registered = new RealPqVerifier(LEAN, SLH, ML, ML_STANDALONE, ML_REG, mlPk, true);
        standalone = new RealPqVerifier(LEAN, SLH, ML, ML_STANDALONE, ML_REG, mlPk, false);
        authRegistered = new PqMultisigAuthenticator(registered);
        authStandalone = new PqMultisigAuthenticator(standalone);

        keystore = new Keystore();
        Keystore keystoreStandalone = new Keystore();
        modelRegistered = new DefaultAccountVerify(keystore, address(0));
        modelStandalone = new DefaultAccountVerify(keystoreStandalone, address(0));

        vm.startPrank(account);
        keystore.addSigner(commitment, bytes12(0), address(authRegistered));
        keystoreStandalone.addSigner(commitment, bytes12(0), address(authStandalone));
        vm.stopPrank();

        _setNonce(address(modelRegistered), vm.parseJsonUint(json, ".nonce"));
        _setNonce(address(modelStandalone), vm.parseJsonUint(json, ".nonce"));

        assertEq(PqBindings.boundMessage(block.chainid, account, vm.parseJsonUint(json, ".nonce"), sighash), boundMsg);
        assertEq(PqBindings.commitment(leanPk, slhPk, mlPk), commitment);
    }

    function test_realVerifiersAcceptSdkVector() public view {
        bytes memory leanMsg = abi.encodePacked(boundMsg, bytes8(0));
        assertTrue(ILeanSphincs(LEAN).verify(leanPk, leanMsg, leanSig));
        assertTrue(registered.verify(0, leanPk, boundMsg, leanSig));
        assertTrue(registered.verify(1, slhPk, boundMsg, slhSig));
        assertTrue(registered.verify(2, mlPk, boundMsg, abi.encodePacked(mlSig, mlJunctions)));
        assertTrue(standalone.verify(2, mlPk, boundMsg, mlSig));
    }

    function test_realVerifiersRejectTamperedSignatures() public view {
        bytes memory badLean = leanSig;
        badLean[0] = bytes1(uint8(badLean[0]) ^ 1);
        bytes memory badSlh = slhSig;
        badSlh[0] = bytes1(uint8(badSlh[0]) ^ 1);
        bytes memory badMl = abi.encodePacked(mlSig, mlJunctions);
        badMl[0] = bytes1(uint8(badMl[0]) ^ 1);
        assertFalse(registered.verify(0, leanPk, boundMsg, badLean));
        assertFalse(registered.verify(1, slhPk, boundMsg, badSlh));
        assertFalse(registered.verify(2, mlPk, boundMsg, badMl));

        bytes memory foreignMl = mlPk;
        foreignMl[0] = bytes1(uint8(foreignMl[0]) ^ 1);
        assertFalse(registered.verify(2, foreignMl, boundMsg, abi.encodePacked(mlSig, mlJunctions)));
    }

    function test_realVerifyLeanAndSlh() public {
        bytes memory auth = _auth(address(authRegistered), true, true, false, false);
        assertTrue(modelRegistered.verify(account, sighash, auth));
        assertEq(modelRegistered.nonce(account), 8);
    }

    function test_realVerifyLeanAndMlRegistered() public {
        bytes memory auth = _auth(address(authRegistered), true, false, true, true);
        assertTrue(modelRegistered.verify(account, sighash, auth));
    }

    function test_realVerifySlhAndMlRegistered() public {
        bytes memory auth = _auth(address(authRegistered), false, true, true, true);
        assertTrue(modelRegistered.verify(account, sighash, auth));
    }

    function test_realVerifyRejectsOneOfThree() public {
        bytes memory auth = _auth(address(authRegistered), true, false, false, false);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        modelRegistered.verify(account, sighash, auth);
    }

    function test_measureDirectAndVerifyGas() public {
        // Copy signatures out of storage before the timer. Cold SLOAD of a 6 KiB signature is not verifier gas.
        bytes memory leanPkMem = leanPk;
        bytes memory slhPkMem = slhPk;
        bytes memory mlPkMem = mlPk;
        bytes memory leanSigMem = leanSig;
        bytes memory slhSigMem = slhSig;
        bytes memory mlSigMem = mlSig;
        bytes memory junctionsMem = mlJunctions;
        bytes32 boundMem = boundMsg;

        uint256 leanGas = _measureLean(leanPkMem, boundMem, leanSigMem);
        uint256 slhGas = _measureCall(SLH, abi.encodePacked(slhPkMem, slhSigMem, boundMem));
        uint256 mlRegGas = _measureCall(ML, abi.encodePacked(registered.mlKey0(), mlSigMem, junctionsMem, boundMem));
        uint256 mlStandaloneGas = _measureCall(ML_STANDALONE, abi.encodePacked(mlPkMem, mlSigMem, boundMem));

        uint256 leanSlh = _measureVerify(modelRegistered, address(authRegistered), true, true, false, false);
        // nonce advanced; restore the vector nonce for the next pair
        _setNonce(address(modelRegistered), 7);
        uint256 leanMl = _measureVerify(modelRegistered, address(authRegistered), true, false, true, true);
        _setNonce(address(modelRegistered), 7);
        uint256 slhMl = _measureVerify(modelRegistered, address(authRegistered), false, true, true, true);

        uint256 leanMlStandalone = _measureVerify(modelStandalone, address(authStandalone), true, false, true, false);
        _setNonce(address(modelStandalone), 7);
        uint256 slhMlStandalone = _measureVerify(modelStandalone, address(authStandalone), false, true, true, false);

        emit log_named_uint("direct leanSPHINCS gas", leanGas);
        emit log_named_uint("direct SLH-DSA-SHA2-128s gas", slhGas);
        emit log_named_uint("direct ML-DSA-44 registered gas", mlRegGas);
        emit log_named_uint("direct ML-DSA-44 standalone gas", mlStandaloneGas);
        emit log_named_uint("VERIFY lean+slh gas", leanSlh);
        emit log_named_uint("VERIFY lean+ml registered gas", leanMl);
        emit log_named_uint("VERIFY slh+ml registered gas", slhMl);
        emit log_named_uint("VERIFY lean+ml standalone gas", leanMlStandalone);
        emit log_named_uint("VERIFY slh+ml standalone gas", slhMlStandalone);

        assertGt(leanGas, 70_000);
        assertGt(slhGas, 400_000);
        assertGt(mlRegGas, 300_000);
        assertGt(mlStandaloneGas, 2_000_000);
        assertGt(leanSlh, 500_000);
        assertGt(leanMl, 400_000);
        assertGt(slhMl, 700_000);
    }

    function _measureLean(bytes memory pk, bytes32 boundMem, bytes memory sig) private view returns (uint256) {
        bytes memory message = abi.encodePacked(boundMem, bytes8(0));
        uint256 before = gasleft();
        bool ok = ILeanSphincs(LEAN).verify(pk, message, sig);
        uint256 used = before - gasleft();
        assertTrue(ok);
        return used;
    }

    function _measureCall(address target, bytes memory input) private view returns (uint256) {
        uint256 before = gasleft();
        (bool ok, bytes memory out) = target.staticcall(input);
        uint256 used = before - gasleft();
        assertTrue(ok);
        assertEq(abi.decode(out, (uint256)), 1);
        return used;
    }

    function _measureVerify(
        DefaultAccountVerify model,
        address authenticator,
        bool s0,
        bool s1,
        bool s2,
        bool registeredMl
    ) private returns (uint256) {
        bytes memory auth = _auth(authenticator, s0, s1, s2, registeredMl);
        uint256 before = gasleft();
        bool ok = model.verify(account, sighash, auth);
        uint256 used = before - gasleft();
        assertTrue(ok);
        return used;
    }

    function _auth(address authenticator, bool s0, bool s1, bool s2, bool registeredMl)
        private
        view
        returns (bytes memory)
    {
        PqMultisigAuthenticator.Member[] memory members = new PqMultisigAuthenticator.Member[](3);
        members[0] = PqMultisigAuthenticator.Member({alg: 0, pk: leanPk, sig: s0 ? leanSig : bytes("")});
        members[1] = PqMultisigAuthenticator.Member({alg: 1, pk: slhPk, sig: s1 ? slhSig : bytes("")});
        bytes memory ml = registeredMl ? abi.encodePacked(mlSig, mlJunctions) : mlSig;
        members[2] = PqMultisigAuthenticator.Member({alg: 2, pk: mlPk, sig: s2 ? ml : bytes("")});
        return abi.encodePacked(authenticator, abi.encode(uint8(2), members));
    }

    function _etch(address target, string memory path) private {
        bytes memory runtime = vm.parseBytes(vm.readFile(path));
        vm.etch(target, runtime);
    }

    function _setNonce(address model, uint256 nonce) private {
        bytes32 slot = keccak256(abi.encode(account, uint256(0)));
        vm.store(model, slot, bytes32(nonce));
    }
}
