// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "../src/Keystore.sol";
import {PqMultisigAuthenticator, IAlgVerifier} from "../src/PqMultisigAuthenticator.sol";
import {DefaultAccountVerify} from "../src/DefaultAccountVerify.sol";
import {MockAlgVerifier} from "../src/MockVerifiers.sol";
import {PqBindings} from "../src/PqBindings.sol";

contract VerifyHandler is Test {
    DefaultAccountVerify public model;
    MockAlgVerifier public mock;
    address public authenticator;
    address public account;
    bytes public leanPk;
    bytes public slhPk;
    bytes public mlPk;
    uint256 public successes;

    constructor(
        DefaultAccountVerify model_,
        MockAlgVerifier mock_,
        address authenticator_,
        address account_,
        bytes memory leanPk_,
        bytes memory slhPk_,
        bytes memory mlPk_
    ) {
        model = model_;
        mock = mock_;
        authenticator = authenticator_;
        account = account_;
        leanPk = leanPk_;
        slhPk = slhPk_;
        mlPk = mlPk_;
    }

    function tryVerify(uint8 mask, uint256 nonceSkew, uint256 chainSkew, bytes32 sighash) external {
        mask = mask % 8;
        bool s0 = mask & 1 != 0;
        bool s1 = mask & 2 != 0;
        bool s2 = mask & 4 != 0;
        uint256 nonce = model.nonce(account) + (nonceSkew % 3);
        uint256 chain = block.chainid + (chainSkew % 2);
        bytes32 bound = PqBindings.boundMessage(chain, account, nonce, sighash);

        PqMultisigAuthenticator.Member[] memory members = new PqMultisigAuthenticator.Member[](3);
        members[0] = PqMultisigAuthenticator.Member(0, leanPk, s0 ? mock.sign(0, leanPk, bound) : bytes(""));
        members[1] = PqMultisigAuthenticator.Member(1, slhPk, s1 ? mock.sign(1, slhPk, bound) : bytes(""));
        members[2] = PqMultisigAuthenticator.Member(2, mlPk, s2 ? mock.sign(2, mlPk, bound) : bytes(""));
        bytes memory auth = abi.encodePacked(authenticator, abi.encode(uint8(2), members));
        try model.verify(account, sighash, auth) {
            successes++;
        } catch {}
    }
}

contract PqMultisigInvariantTest is Test {
    DefaultAccountVerify model;
    VerifyHandler handler;
    address account = address(0xB0B);

    function setUp() public {
        Keystore keystore = new Keystore();
        MockAlgVerifier mock = new MockAlgVerifier();
        PqMultisigAuthenticator authenticator = new PqMultisigAuthenticator(IAlgVerifier(address(mock)));
        model = new DefaultAccountVerify(keystore, address(0));

        bytes memory leanPk = hex"aa";
        bytes memory slhPk = hex"bb";
        bytes memory mlPk = hex"cc";
        bytes32 id = PqBindings.commitment(leanPk, slhPk, mlPk);
        vm.prank(account);
        keystore.addSigner(id, bytes12(0), address(authenticator));

        handler = new VerifyHandler(model, mock, address(authenticator), account, leanPk, slhPk, mlPk);
        targetContract(address(handler));
    }

    function invariant_nonceEqualsSuccesses() public view {
        assertEq(model.nonce(account), handler.successes());
    }

    function invariant_approvalMatchesSuccess() public view {
        if (handler.successes() == 0) {
            assertFalse(model.approved(account));
        } else {
            assertTrue(model.approved(account));
        }
    }
}
