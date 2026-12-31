// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IAlgVerifier} from "./PqMultisigAuthenticator.sol";
import {ILeanSphincs} from "./ILeanSphincs.sol";

/// @notice Dispatches to the real EVM verifiers for leanSPHINCS, SLH-DSA-SHA2-128s, and ML-DSA-44.
/// @dev SLH-DSA and ML-DSA contracts take raw calldata and return the word 1, or revert.
///      The registered ML-DSA-44 path expects the member signature as `sig || junctions(600)`.
///      The standalone path expects the 2420-byte FIPS 204 signature and the standard public key.
contract RealPqVerifier is IAlgVerifier {
    uint8 internal constant ALG_LEAN = 0;
    uint8 internal constant ALG_SLH = 1;
    uint8 internal constant ALG_ML = 2;

    address public immutable lean;
    address public immutable slh;
    address public immutable mldsa;
    address public immutable mldsaStandalone;
    address public immutable mlKey0;
    bytes32 public immutable mlPkHash;
    bool public immutable useRegisteredMl;

    error MlRegisterFailed();

    constructor(
        address lean_,
        address slh_,
        address mldsa_,
        address mldsaStandalone_,
        address mldsaRegister_,
        bytes memory mlPk,
        bool useRegisteredMl_
    ) {
        lean = lean_;
        slh = slh_;
        mldsa = mldsa_;
        mldsaStandalone = mldsaStandalone_;
        useRegisteredMl = useRegisteredMl_;
        mlPkHash = keccak256(mlPk);
        if (useRegisteredMl_) {
            (bool ok, bytes memory out) = mldsaRegister_.call(abi.encodePacked(mlPk, uint8(0)));
            if (!ok || out.length != 20) revert MlRegisterFailed();
            mlKey0 = address(bytes20(out));
        } else {
            mlKey0 = address(0);
        }
    }

    function verify(uint8 alg, bytes calldata pk, bytes32 bound, bytes calldata sig) external view returns (bool) {
        if (alg == ALG_LEAN) return _lean(pk, bound, sig);
        if (alg == ALG_SLH) return _slh(pk, bound, sig);
        if (alg == ALG_ML) return _ml(pk, bound, sig);
        return false;
    }

    function _lean(bytes calldata pk, bytes32 bound, bytes calldata sig) private view returns (bool) {
        if (pk.length != 40 || sig.length != 6772) return false;
        bytes memory message = abi.encodePacked(bound, bytes8(0));
        try ILeanSphincs(lean).verify(pk, message, sig) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function _slh(bytes calldata pk, bytes32 bound, bytes calldata sig) private view returns (bool) {
        if (pk.length != 32 || sig.length != 7856) return false;
        return _wordOne(slh, abi.encodePacked(pk, sig, bound));
    }

    function _ml(bytes calldata pk, bytes32 bound, bytes calldata sig) private view returns (bool) {
        if (pk.length != 1312) return false;
        if (useRegisteredMl) {
            if (sig.length != 2420 + 600 || mlKey0 == address(0)) return false;
            if (keccak256(pk) != mlPkHash) return false;
            return _wordOne(mldsa, abi.encodePacked(mlKey0, sig, bound));
        }
        if (sig.length != 2420) return false;
        return _wordOne(mldsaStandalone, abi.encodePacked(pk, sig, bound));
    }

    function _wordOne(address target, bytes memory input) private view returns (bool) {
        (bool ok, bytes memory out) = target.staticcall(input);
        if (!ok || out.length != 32) return false;
        return abi.decode(out, (uint256)) == 1;
    }
}
