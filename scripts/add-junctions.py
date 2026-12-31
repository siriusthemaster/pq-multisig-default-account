#!/usr/bin/env python3
"""Add ML-DSA-44 junctions for the fixed SDK vector.

The registered MLDSA44 verifier takes sig || junctions. Junctions are a
function of the public key, the signature, and the message. They are not secret.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vendor" / "evm-pq-ref"))
import mldsa_junctions
import mldsa_k2pk

path = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "docs" / "lean-vector.json")
vector = json.loads(path.read_text())
pk = bytes.fromhex(vector["ml_pk"])
sig = bytes.fromhex(vector["ml_sig"])
msg = bytes.fromhex(vector["bound"])
expanded = mldsa_k2pk.expand("MLDSA44", pk)
junctions = mldsa_junctions.junctions("MLDSA44", expanded, sig, msg)
if len(junctions) != 600:
    raise SystemExit(f"junctions length {len(junctions)}")
vector["ml_junctions"] = junctions.hex()
path.write_text(json.dumps(vector, indent=2) + "\n")
print(f"wrote ml_junctions to {path}")
