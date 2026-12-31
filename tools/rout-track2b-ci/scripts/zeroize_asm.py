#!/usr/bin/env python3
"""Zeroize ASM check: disassemble a wipe symbol in a release
binary and assert the wipe stores survived optimisation.
Same check as tools/rout-edge-tcb/scripts/zeroize_asm.py (#381),
generalised to take the symbol name. This is structural
evidence only; the constant-time claim comes from the
ctgrind-method memcheck run, never from this script.
Usage: zeroize_asm.py <binary> <symbol>"""
import subprocess
import sys


def main():
    binary, symbol = sys.argv[1], sys.argv[2]
    dis = subprocess.run(
        ["objdump", "-d", f"--disassemble={symbol}", binary],
        capture_output=True, text=True,
    ).stdout
    body = [l for l in dis.splitlines()
            if l.strip() and ":" in l.split("\t")[0] and "\t" in l]
    print("\n".join(body[:60]))
    stores = [l for l in body if any(
        op in l for op in ("mov %", "movb", "movq", "movdqu",
                           "movaps", "movups", "stos", "rep stos"))]
    has_call = any("call" in l for l in body)
    has_loop = any(("jmp" in l or "jne" in l or "jae" in l
                    or "jb" in l) for l in body)
    print(f"wipe symbol={symbol} instructions={len(body)} "
          f"store_like={len(stores)} call={has_call} "
          f"loop_branch={has_loop}")
    if len(body) < 5 or (not stores and not has_call):
        print("FAIL: wipe looks optimised away")
        return 1
    print("zeroize ASM check OK (stores present in release binary)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
