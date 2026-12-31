// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Pure policy used by Halmos. Accepts a 2-of-3 authorization only when
///         algorithms and key ids are distinct and at least two signatures are valid.
library Policy {
    function accept(
        uint8 threshold,
        uint8 alg0,
        uint8 alg1,
        uint8 alg2,
        bytes32 id0,
        bytes32 id1,
        bytes32 id2,
        bool v0,
        bool v1,
        bool v2
    ) internal pure returns (bool) {
        if (threshold != 2) return false;
        if (alg0 > 2 || alg1 > 2 || alg2 > 2) return false;
        if (alg0 == alg1 || alg0 == alg2 || alg1 == alg2) return false;
        if (id0 == 0 || id1 == 0 || id2 == 0) return false;
        if (id0 == id1 || id0 == id2 || id1 == id2) return false;
        uint256 n = 0;
        if (v0) n++;
        if (v1) n++;
        if (v2) n++;
        return n >= 2;
    }
}

contract PolicyHarness {
    function accept(
        uint8 threshold,
        uint8 alg0,
        uint8 alg1,
        uint8 alg2,
        bytes32 id0,
        bytes32 id1,
        bytes32 id2,
        bool v0,
        bool v1,
        bool v2
    ) external pure returns (bool) {
        return Policy.accept(threshold, alg0, alg1, alg2, id0, id1, id2, v0, v1, v2);
    }
}
