// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "../src/Keystore.sol";
import {PqMultisigAuthenticator, IAlgVerifier} from "../src/PqMultisigAuthenticator.sol";
import {DefaultAccountVerify} from "../src/DefaultAccountVerify.sol";
import {MockAlgVerifier, NativeAggregateVerifier} from "../src/MockVerifiers.sol";
import {PqBindings} from "../src/PqBindings.sol";
import {PolicyHarness} from "../src/Policy.sol";

contract PqMultisigTest is Test {
    Keystore keystore;
    MockAlgVerifier mock;
    PqMultisigAuthenticator authenticator;
    NativeAggregateVerifier aggregateVerifier;
    DefaultAccountVerify accountModel;
    PolicyHarness policy;

    address account = address(0xA11CE);
    bytes leanPk = hex"11111111111111111111111111111111111111111111111111111111111111111111111111111111";
    bytes slhPk = hex"2222222222222222222222222222222222222222222222222222222222222222";
    bytes mlPk = hex"3333333333333333333333333333333333333333333333333333333333333333";

    function setUp() public {
        keystore = new Keystore();
        mock = new MockAlgVerifier();
        authenticator = new PqMultisigAuthenticator(IAlgVerifier(address(mock)));
        bytes32 id = PqBindings.commitment(leanPk, slhPk, mlPk);
        aggregateVerifier = new NativeAggregateVerifier(IAlgVerifier(address(mock)), id);
        accountModel = new DefaultAccountVerify(keystore, address(aggregateVerifier));
        policy = new PolicyHarness();

        vm.prank(account);
        keystore.addSigner(id, bytes12(0), address(authenticator));
    }

    function _member(uint8 alg, bytes memory pk, bytes32 bound, bool sign) internal view returns (PqMultisigAuthenticator.Member memory) {
        bytes memory sig;
        if (sign) sig = mock.sign(alg, pk, bound);
        return PqMultisigAuthenticator.Member({alg: alg, pk: pk, sig: sig});
    }

    function _auth(bytes32 bound, bool s0, bool s1, bool s2) internal view returns (bytes memory) {
        PqMultisigAuthenticator.Member[] memory members = new PqMultisigAuthenticator.Member[](3);
        members[0] = _member(0, leanPk, bound, s0);
        members[1] = _member(1, slhPk, bound, s1);
        members[2] = _member(2, mlPk, bound, s2);
        return abi.encodePacked(address(authenticator), abi.encode(uint8(2), members));
    }

    function _bound(uint256 nonce, bytes32 sighash) internal view returns (bytes32) {
        return PqBindings.boundMessage(block.chainid, account, nonce, sighash);
    }

    function test_twoOfThreeLeanAndSlh() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(0, sighash);
        assertTrue(accountModel.verify(account, sighash, _auth(bound, true, true, false)));
        assertEq(accountModel.nonce(account), 1);
        assertTrue(accountModel.approved(account));
    }

    function test_twoOfThreeLeanAndMl() public {
        bytes32 sighash = keccak256("tx2");
        bytes32 bound = _bound(0, sighash);
        assertTrue(accountModel.verify(account, sighash, _auth(bound, true, false, true)));
    }

    function test_twoOfThreeSlhAndMl() public {
        bytes32 sighash = keccak256("tx3");
        bytes32 bound = _bound(0, sighash);
        assertTrue(accountModel.verify(account, sighash, _auth(bound, false, true, true)));
    }

    function test_rejectOneOfThree() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(0, sighash);
        bytes memory auth = _auth(bound, true, false, false);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);
    }

    function test_rejectSameAlgorithmTwice() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(0, sighash);
        PqMultisigAuthenticator.Member[] memory members = new PqMultisigAuthenticator.Member[](3);
        members[0] = _member(0, leanPk, bound, true);
        members[1] = _member(0, leanPk, bound, true);
        members[2] = _member(2, mlPk, bound, true);
        bytes memory auth = abi.encodePacked(address(authenticator), abi.encode(uint8(2), members));
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);
    }

    function test_rejectSameKeyTwice() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(0, sighash);
        PqMultisigAuthenticator.Member[] memory members = new PqMultisigAuthenticator.Member[](3);
        members[0] = _member(0, leanPk, bound, true);
        members[1] = _member(1, leanPk, bound, true); // same key bytes under another algorithm label
        members[2] = _member(2, mlPk, bound, true);
        // member ids include the algorithm byte, so also force an identical id path:
        // use the same alg is already covered; here we check identical pk with identical alg via policy harness
        bytes memory auth = abi.encodePacked(address(authenticator), abi.encode(uint8(2), members));
        // different algs, same pk bytes: ids differ because alg is hashed in. The authenticator still
        // requires the committed keys, so the commitment will not match the stored row.
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);

        bytes32 id = keccak256("same");
        assertFalse(policy.accept(2, 0, 1, 2, id, id, keccak256("c"), true, true, false));
    }

    function test_rejectWrongChain() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = PqBindings.boundMessage(block.chainid + 1, account, 0, sighash);
        bytes memory auth = _auth(bound, true, true, false);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);
    }

    function test_rejectWrongNonce() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(1, sighash);
        bytes memory auth = _auth(bound, true, true, false);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);
    }

    function test_rejectReplay() public {
        bytes32 sighash = keccak256("tx");
        bytes32 bound = _bound(0, sighash);
        bytes memory auth = _auth(bound, true, true, false);
        assertTrue(accountModel.verify(account, sighash, auth));
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verify(account, sighash, auth);
        // auth was built before expectRevert, so the replay call is the one expected to revert.
    }

    function test_create2CommitsToCommitment() public view {
        bytes32 id = PqBindings.commitment(leanPk, slhPk, mlPk);
        address a = PqBindings.create2Address(address(authenticator), id);
        address b = PqBindings.create2Address(address(authenticator), id);
        assertEq(a, b);
        bytes32 id2 = id;
        id2 ^= bytes32(uint256(1));
        assertTrue(a != PqBindings.create2Address(address(authenticator), id2));
    }

    function test_aggregatePath() public {
        bytes32 sighash = keccak256("agg");
        bytes32 bound = _bound(0, sighash);
        bytes memory proof = _proof(0, sighash, bound, true, true, false, leanPk, slhPk, mlPk);
        assertTrue(accountModel.verifyAggregate(account, sighash, proof));
        assertEq(accountModel.nonce(account), 1);
        assertEq(address(accountModel.aggregateVerifier()), address(aggregateVerifier));
    }

    function test_aggregateRejectsWrongNonceAndOneOfThree() public {
        bytes32 sighash = keccak256("agg");
        bytes32 bound = _bound(0, sighash);

        bytes memory one = _proof(0, sighash, bound, true, false, false, leanPk, slhPk, mlPk);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verifyAggregate(account, sighash, one);

        bytes memory wrongNonce = _proof(1, sighash, bound, true, true, false, leanPk, slhPk, mlPk);
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verifyAggregate(account, sighash, wrongNonce);
    }

    function test_aggregateRejectsForeignKeys() public {
        bytes32 sighash = keccak256("agg");
        bytes32 bound = _bound(0, sighash);
        bytes memory foreignLean = hex"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        bytes memory foreignSlh = hex"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        bytes memory proof = _proof(0, sighash, bound, true, true, false, foreignLean, foreignSlh, mlPk);
        // The header still names the stored commitment. The presented keys do not.
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verifyAggregate(account, sighash, proof);
        assertFalse(aggregateVerifier.verifyAggregate(account, block.chainid, 0, sighash, proof));
    }

    function test_aggregateIgnoresAlwaysTrueVerifier() public {
        AlwaysTrueAggregate alwaysTrue = new AlwaysTrueAggregate();
        bytes32 sighash = keccak256("agg");
        // A proof the pinned verifier rejects stays rejected. The always-true contract is not consulted.
        vm.expectRevert(DefaultAccountVerify.NotAuthorized.selector);
        accountModel.verifyAggregate(account, sighash, hex"00");
        assertTrue(alwaysTrue.verifyAggregate(account, block.chainid, 0, sighash, hex"00"));
        assertEq(address(accountModel.aggregateVerifier()), address(aggregateVerifier));
        assertTrue(address(accountModel.aggregateVerifier()) != address(alwaysTrue));
    }

    function _proof(
        uint256 nonce,
        bytes32 sighash,
        bytes32 bound,
        bool s0,
        bool s1,
        bool s2,
        bytes memory pk0,
        bytes memory pk1,
        bytes memory pk2
    ) internal view returns (bytes memory) {
        bytes memory body = abi.encodePacked(
            _proofMember(0, pk0, bound, s0),
            _proofMember(1, pk1, bound, s1),
            _proofMember(2, pk2, bound, s2)
        );
        return abi.encodePacked(
            bytes8("PQMSAGG1"),
            uint8(1),
            _u64(block.chainid),
            bytes20(account),
            _u64(nonce),
            sighash,
            PqBindings.commitment(leanPk, slhPk, mlPk),
            uint8(3),
            body
        );
    }

    function _proofMember(uint8 alg, bytes memory pk, bytes32 bound, bool signed) internal view returns (bytes memory) {
        bytes memory sig = signed ? mock.sign(alg, pk, bound) : bytes("");
        return abi.encodePacked(alg, uint16(pk.length), pk, uint16(sig.length), sig);
    }

    function _u64(uint256 v) internal pure returns (bytes8) {
        return bytes8(uint64(v));
    }
}

/// @notice Always returns true. Used to show VERIFY does not take a verifier from calldata.
contract AlwaysTrueAggregate {
    function commitment() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verifyAggregate(address, uint256, uint256, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}
