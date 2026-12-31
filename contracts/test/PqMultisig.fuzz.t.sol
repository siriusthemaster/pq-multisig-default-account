// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PolicyHarness} from "../src/Policy.sol";
import {PqBindings} from "../src/PqBindings.sol";

contract PqMultisigFuzzTest is Test {
    PolicyHarness policy;

    function setUp() public {
        policy = new PolicyHarness();
    }

    function testFuzz_thresholdNeedsTwoDistinctAlgorithms(
        uint8 alg0,
        uint8 alg1,
        uint8 alg2,
        bytes32 id0,
        bytes32 id1,
        bytes32 id2,
        bool v0,
        bool v1,
        bool v2
    ) public view {
        bool ok = policy.accept(2, alg0, alg1, alg2, id0, id1, id2, v0, v1, v2);
        uint256 n = (v0 ? 1 : 0) + (v1 ? 1 : 0) + (v2 ? 1 : 0);
        bool distinctAlg = alg0 <= 2 && alg1 <= 2 && alg2 <= 2 && alg0 != alg1 && alg0 != alg2 && alg1 != alg2;
        bool distinctId = id0 != 0 && id1 != 0 && id2 != 0 && id0 != id1 && id0 != id2 && id1 != id2;
        if (ok) {
            assertTrue(distinctAlg && distinctId && n >= 2);
        }
        if (!(distinctAlg && distinctId && n >= 2)) {
            assertFalse(ok);
        }
    }

    function testFuzz_boundMessageChangesWithChainNonceAccount(
        uint256 chainA,
        uint256 chainB,
        uint256 nonceA,
        uint256 nonceB,
        address accountA,
        address accountB,
        bytes32 sighash
    ) public pure {
        vm.assume(chainA != chainB || nonceA != nonceB || accountA != accountB);
        bytes32 a = PqBindings.boundMessage(chainA, accountA, nonceA, sighash);
        bytes32 b = PqBindings.boundMessage(chainB, accountB, nonceB, sighash);
        assertTrue(a != b);
    }

    function testFuzz_commitmentChangesWhenKeyChanges(bytes memory leanPk, bytes memory slhPk, bytes memory mlPk)
        public
        pure
    {
        vm.assume(leanPk.length > 0 && leanPk.length < 64);
        vm.assume(slhPk.length > 0 && slhPk.length < 64);
        vm.assume(mlPk.length > 0 && mlPk.length < 64);
        bytes32 c1 = PqBindings.commitment(leanPk, slhPk, mlPk);
        leanPk[0] = bytes1(uint8(leanPk[0]) ^ 1);
        bytes32 c2 = PqBindings.commitment(leanPk, slhPk, mlPk);
        assertTrue(c1 != c2);
    }
}
