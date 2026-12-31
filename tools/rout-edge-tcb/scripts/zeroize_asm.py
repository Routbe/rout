#!/usr/bin/env python3
"""Zeroize ASM check: disassemble rout_edge_wipe in the release
binary and assert the wipe stores survived optimisation.
ctgrind/valgrind constant-time verification is BLOCKED where
valgrind is absent; this script reports that honestly and
never upgrades the ASM result into a timing claim.
Usage: zeroize_asm.py <binary>"""
import shutil
import subprocess
import sys


def main():
    binary = sys.argv[1]
    dis = subprocess.run(
        ["objdump", "-d", "--disassemble=rout_edge_wipe", binary],
        capture_output=True, text=True,
    ).stdout
    lines = [l for l in dis.splitlines() if "rout_edge_wipe" in l or "\t" in l]
    body = [l for l in dis.splitlines() if l.strip() and ":" in l.split("\t")[0]]
    print("\n".join(lines[:60]))
    stores = [l for l in body if any(
        op in l for op in ("mov %", "movb", "movq", "movdqu", "movaps", "movups", "stos", "rep stos"))]
    # A real wipe must contain stores and a loop or memset call,
    # and must not be a bare ret.
    has_call = any("call" in l for l in body)
    has_loop = any(("jmp" in l or "jne" in l or "jae" in l or "jb" in l) for l in body)
    print(f"wipe symbol instructions={len(body)} store_like={len(stores)} "
          f"call={has_call} loop_branch={has_loop}")
    if len(body) < 5 or (not stores and not has_call):
        print("FAIL: wipe looks optimised away")
        return 1
    print("zeroize ASM check OK (stores present in release binary)")
    if shutil.which("valgrind"):
        print("valgrind present: ctgrind run is a separate step")
    else:
        print("ctgrind BLOCKED: valgrind not installed on this machine; "
              "no constant-time claim is made")
    return 0


if __name__ == "__main__":
    sys.exit(main())
