// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IAlgVerifier} from "./PqMultisigAuthenticator.sol";
import {PqBindings} from "./PqBindings.sol";

/// @notice Test verifier. A signature is accepted only when it equals keccak256(pk || bound || alg).
/// @dev This lets Foundry and Halmos exercise policy without the PQ primitives in the EVM.
contract MockAlgVerifier is IAlgVerifier {
    function sign(uint8 alg, bytes calldata pk, bytes32 bound) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(pk, bound, alg)));
    }

    function verify(uint8 alg, bytes calldata pk, bytes32 bound, bytes calldata sig) external pure returns (bool) {
        if (sig.length != 32) return false;
        return keccak256(sig) == keccak256(abi.encodePacked(keccak256(abi.encodePacked(pk, bound, alg))));
    }
}

interface IAggregateVerifier {
    function commitment() external view returns (bytes32);
    function verifyAggregate(
        address account,
        uint256 chainId,
        uint256 nonce,
        bytes32 sighash,
        bytes calldata proof
    ) external view returns (bool);
}

/// @notice Native aggregate verifier model. Not a leanPCS STARK verifier.
/// @dev The proof must present all three keys. The commitment is recomputed from those keys.
contract NativeAggregateVerifier is IAggregateVerifier {
    IAlgVerifier public immutable verifier;
    bytes32 public immutable commitment;

    constructor(IAlgVerifier verifier_, bytes32 commitment_) {
        verifier = verifier_;
        commitment = commitment_;
    }

    function verifyAggregate(
        address account,
        uint256 chainId,
        uint256 nonce,
        bytes32 sighash,
        bytes calldata proof
    ) external view returns (bool) {
        if (!_headerOk(proof, account, chainId, nonce, sighash)) return false;
        bytes32 bound = keccak256(abi.encode(keccak256("pqms.bound.v1"), chainId, account, nonce, sighash));
        return _members(proof, bound);
    }

    function _headerOk(
        bytes calldata proof,
        address account,
        uint256 chainId,
        uint256 nonce,
        bytes32 sighash
    ) private view returns (bool) {
        if (proof.length < 110) return false;
        if (bytes8(proof[:8]) != bytes8("PQMSAGG1")) return false;
        if (uint8(proof[8]) != 1) return false;
        if (_u64(proof, 9) != chainId) return false;
        if (address(bytes20(proof[17:37])) != account) return false;
        if (_u64(proof, 37) != nonce) return false;
        if (bytes32(proof[45:77]) != sighash) return false;
        if (bytes32(proof[77:109]) != commitment) return false;
        if (uint8(proof[109]) != 3) return false;
        return true;
    }

    function _members(bytes calldata proof, bytes32 bound) private view returns (bool) {
        uint256 i = 110;
        bool[3] memory seenAlg;
        bytes32[3] memory ids;
        bytes[3] memory pks;
        uint256 signed = 0;

        for (uint256 k; k < 3; k++) {
            if (i + 3 > proof.length) return false;
            uint8 alg = uint8(proof[i]);
            uint16 pkLen = uint16(bytes2(proof[i + 1:i + 3]));
            uint256 pkStart = i + 3;
            uint256 sigLenAt = pkStart + pkLen;
            if (sigLenAt + 2 > proof.length) return false;
            uint16 sigLen = uint16(bytes2(proof[sigLenAt:sigLenAt + 2]));
            uint256 sigStart = sigLenAt + 2;
            if (sigStart + sigLen > proof.length) return false;
            if (alg > 2 || seenAlg[alg] || pkLen == 0) return false;
            seenAlg[alg] = true;

            bytes32 idm = PqBindings.memberId(alg, proof[pkStart:pkStart + pkLen]);
            if (idm == bytes32(0)) return false;
            for (uint256 j; j < k; j++) {
                if (ids[j] == idm) return false;
            }
            ids[k] = idm;
            pks[alg] = proof[pkStart:pkStart + pkLen];

            if (sigLen != 0) {
                if (!verifier.verify(alg, proof[pkStart:pkStart + pkLen], bound, proof[sigStart:sigStart + sigLen])) {
                    return false;
                }
                signed++;
            }
            i = sigStart + sigLen;
        }

        if (i != proof.length || signed < 2) return false;
        if (!seenAlg[0] || !seenAlg[1] || !seenAlg[2]) return false;
        return PqBindings.commitment(pks[0], pks[1], pks[2]) == commitment;
    }

    function _u64(bytes calldata proof, uint256 i) private pure returns (uint256 v) {
        for (uint256 k; k < 8; k++) {
            v = (v << 8) | uint8(proof[i + k]);
        }
    }
}
