// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Policy} from "../src/Policy.sol";

/// @notice Halmos properties for the 2-of-3 policy.
contract PolicyHalmosTest {
    function check_oneValidSignatureRejected(
        uint8 alg0,
        uint8 alg1,
        uint8 alg2,
        bytes32 id0,
        bytes32 id1,
        bytes32 id2
    ) public pure {
        assert(!Policy.accept(2, alg0, alg1, alg2, id0, id1, id2, true, false, false));
        assert(!Policy.accept(2, alg0, alg1, alg2, id0, id1, id2, false, true, false));
        assert(!Policy.accept(2, alg0, alg1, alg2, id0, id1, id2, false, false, true));
    }

    function check_sameAlgorithmRejected(bytes32 id0, bytes32 id1, bytes32 id2) public pure {
        assert(!Policy.accept(2, 0, 0, 2, id0, id1, id2, true, true, true));
        assert(!Policy.accept(2, 1, 0, 1, id0, id1, id2, true, true, true));
    }

    function check_sameKeyRejected(uint8 alg0, uint8 alg1, uint8 alg2, bytes32 id) public pure {
        assert(!Policy.accept(2, alg0, alg1, alg2, id, id, keccak256("other"), true, true, false));
    }

    function check_distinctTwoOfThreeAccepted() public pure {
        assert(
            Policy.accept(
                2, 0, 1, 2, keccak256("a"), keccak256("b"), keccak256("c"), true, true, false
            )
        );
    }
}
