"""SLH-DSA-SHA2-128s by OpenSSL (3.5 or later, the program `openssl`): signatures from code that is neither this
repository's nor the package slh-dsa's, for the tests and the gas figures of SLHDSA128s. The keys are made from
seeds and the signatures are the deterministic ones, so each run makes the same.
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "ref")]
import slhdsa_ref as ref

OPENSSL = os.environ.get("OPENSSL", "openssl")
P = ref.P128S
HEAD = 2 * P.n + P.sig


def sign(seed, msg, context=b""):
    """The key made from `seed` (48 bytes: SK.seed, SK.prf, PK.seed) and its signature of msg: (pk, signature)."""
    with tempfile.TemporaryDirectory() as tmp:
        key, given, signed, public = (os.path.join(tmp, name) for name in ("key", "msg", "sig", "pub"))
        open(given, "wb").write(msg)
        options = ["-pkeyopt", "deterministic:1"] + (["-pkeyopt", "hexcontext-string:" + context.hex()] if context else [])
        for command in (["genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-pkeyopt", "hexseed:" + seed.hex(), "-out", key],
                        ["pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public],
                        ["pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", given, "-out", signed] + options):
            run = subprocess.run([OPENSSL] + command, capture_output=True, text=True)
            assert run.returncode == 0, "openssl %s: %s" % (command[0], run.stderr)
        pk, sig = open(public, "rb").read()[-2 * P.n:], open(signed, "rb").read()
    assert pk[:P.n] == seed[2 * P.n:] and len(sig) == P.sig
    return pk, sig


def answer_internal(data):
    """What slh_verify_internal says of the input pk || sig || M', as SLHDSA128sI reads it."""
    return len(data) >= HEAD and ref.verify_internal(P, data[:2 * P.n], data[HEAD:], data[2 * P.n:HEAD])


def steps(pk, sig, m):
    """How many steps the chains of the seven one-time signatures run in slh_verify_internal(m, sig, pk): what the
    gas of a verification depends on."""
    count, plain = [0], ref.F

    def counted(par, seed, ad, value):
        count[0] += ad[9] == ref.WOTS_HASH
        return plain(par, seed, ad, value)

    ref.F = counted
    try:
        ref.verify_internal(P, pk, m, sig)
    finally:
        ref.F = plain
    return count[0]
