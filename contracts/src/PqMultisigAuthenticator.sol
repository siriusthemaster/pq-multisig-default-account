// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IAuthenticator} from "./IKeystore.sol";
import {PqBindings} from "./PqBindings.sol";

interface IAlgVerifier {
    function verify(uint8 alg, bytes calldata pk, bytes32 bound, bytes calldata sig) external view returns (bool);
}

/// @notice 2-of-3 authenticator. The Keystore row id is the commitment to the three keys.
/// @dev `authenticate` treats `hash` as the already bound message. The VERIFY model builds that message.
contract PqMultisigAuthenticator is IAuthenticator {
    IAlgVerifier public immutable verifier;

    struct Member {
        uint8 alg;
        bytes pk;
        bytes sig;
    }

    error BadThreshold();
    error BadMemberCount();
    error SameAlgorithmTwice();
    error SameKeyTwice();
    error UnknownAlgorithm();
    error CommitmentMismatch();

    constructor(IAlgVerifier verifier_) {
        verifier = verifier_;
    }

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id) {
        return _check(hash, data);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id) {
        // The research model puts the bound message in the first 32 bytes of data.
        if (data.length < 32) return 0;
        bytes32 hash = bytes32(data[:32]);
        return _check(hash, data[32:]);
    }

    function _check(bytes32 bound, bytes calldata data) private view returns (bytes32) {
        (uint8 threshold, Member[] memory members) = abi.decode(data, (uint8, Member[]));
        if (threshold != PqBindings.THRESHOLD) return 0;
        if (members.length != 3) return 0;

        bool[3] memory seenAlg;
        bytes32[3] memory ids;
        bytes[3] memory pks;
        uint256 signed = 0;

        for (uint256 i; i < 3; i++) {
            Member memory m = members[i];
            if (m.alg > 2 || seenAlg[m.alg]) return 0;
            seenAlg[m.alg] = true;
            bytes32 idm = PqBindings.memberId(m.alg, m.pk);
            if (idm == bytes32(0)) return 0;
            for (uint256 j; j < i; j++) {
                if (ids[j] == idm) return 0;
            }
            ids[i] = idm;
            pks[m.alg] = m.pk;
            if (_signed(m, bound)) signed++;
        }

        if (!seenAlg[0] || !seenAlg[1] || !seenAlg[2]) return 0;
        if (signed < PqBindings.THRESHOLD) return 0;
        return PqBindings.commitment(pks[0], pks[1], pks[2]);
    }

    function _signed(Member memory m, bytes32 bound) private view returns (bool) {
        if (m.sig.length == 0) return false;
        return verifier.verify(m.alg, m.pk, bound, m.sig);
    }
}
