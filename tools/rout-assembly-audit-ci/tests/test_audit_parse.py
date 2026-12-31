#!/usr/bin/env python3
"""Parser unit tests: GNU vs LLVM mnemonic spellings (div vs divq)."""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from audit_assembly import parse

GNU = "0000 <f>:\n   0:\tje 10 <f+0x10>\n   2:\tdiv %rcx\n   4:\tjmp 0 <f>\n   6:\tret\n"
LLVM = "0000 <f>:\n       0:     \tje\t0x10 <f+0x10>\n       2:     \tdivq\t%rcx\n       4:     \tjmp\t0 <f>\n       6:     \tretq\n"
g, l = parse(GNU)["f"], parse(LLVM)["f"]
assert g == l, (g, l)
assert g["cond_jump"] == 1 and g["div"] == 1 and g["insns"] == 4, g
print("PASS test_audit_parse gnu_llvm_spellings_agree")
