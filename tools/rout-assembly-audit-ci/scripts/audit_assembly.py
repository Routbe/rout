#!/usr/bin/env python3
"""ROUT / Delplanche Track A: LLVM-objdump + GNU objdump assembly audit.

Static complement to Draft #393 ctgrind (dynamic taint). This script
claims ONLY what disassembly shows for the isolated subjects in
src/lib.rs: branchless primitives must contain zero conditional jumps
and zero div/idiv; deliberately leaky canaries MUST be flagged
(conditional jump / div present), else the audit proves nothing.
Both disassemblers must agree exactly per symbol per category.
Exit 0 = PASS, 1 = FAIL (fail-closed: missing tool/symbol = FAIL).
"""
import re, shutil, subprocess, sys

CT = ["rout_ct_eq_32", "rout_ct_select_u64", "rout_ct_range_i32", "rout_ct_zeroize_32"]
CANARY_BRANCH = ["rout_canary_early_exit_eq", "rout_canary_secret_branch"]
CANARY_DIV = ["rout_canary_div"]
ALL = CT + CANARY_BRANCH + CANARY_DIV
COND = re.compile(r"^j[a-z]+$")          # je/jne/ja/... (jmp excluded below)
CATS = ("cond_jump", "div", "cmov", "setcc", "insns")

def parse(text):
    """symbol -> {category: count}; handles GNU and LLVM objdump -d output."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"^[0-9a-f]+ <([A-Za-z0-9_.$]+)>:", line.strip())
        if m:
            cur = m.group(1)
            out.setdefault(cur, dict.fromkeys(CATS, 0))
            continue
        if cur is None or ":" not in line:
            continue
        # instruction field: after "addr:\t" (GNU) or "addr:  " (LLVM)
        parts = line.split(":", 1)[1].strip().split()
        if not parts:
            continue
        mn = parts[0].lower()
        if not re.fullmatch(r"[a-z][a-z0-9.]*", mn):
            continue
        out[cur]["insns"] += 1
        if COND.match(mn) and mn != "jmp":
            out[cur]["cond_jump"] += 1
        elif re.fullmatch(r"i?div[bwlq]?", mn):  # GNU div/idiv, LLVM divq/divl
            out[cur]["div"] += 1
        elif mn.startswith("cmov"):
            out[cur]["cmov"] += 1
        elif mn.startswith("set") and len(mn) > 3:
            out[cur]["setcc"] += 1
    return out

def run(tool, archive):
    exe = shutil.which(tool)
    if not exe:
        print(f"FAIL tool-missing {tool}"); sys.exit(1)
    ver = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    r = subprocess.run([exe, "-d", "--no-show-raw-insn", archive],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print(f"FAIL {tool} exit={r.returncode} {r.stderr[:300]}"); sys.exit(1)
    print(f"TOOL {tool}: {ver}")
    return parse(r.stdout)

def main():
    archive = sys.argv[1] if len(sys.argv) > 1 else "target/release/librout_assembly_audit.a"
    gnu = run("objdump", archive)
    llvm = run("llvm-objdump", archive)
    fail = 0
    for sym in ALL:
        for name, table in (("gnu", gnu), ("llvm", llvm)):
            if sym not in table or table[sym]["insns"] == 0:
                print(f"FAIL missing-symbol {name} {sym}"); fail = 1
        if fail: continue
        g, l = gnu[sym], llvm[sym]
        agree = all(g[c] == l[c] for c in CATS)
        print(f"ASMRESULT {sym} cond_jump={g['cond_jump']} div={g['div']} "
              f"cmov={g['cmov']} setcc={g['setcc']} insns={g['insns']} "
              f"gnu_llvm_agree={str(agree).lower()}")
        if not agree:
            print(f"FAIL disassembler-disagreement {sym} gnu={g} llvm={l}"); fail = 1
        if sym in CT and (g["cond_jump"] != 0 or g["div"] != 0):
            print(f"FAIL ct-subject-not-branchless {sym}"); fail = 1
        if sym in CANARY_BRANCH and g["cond_jump"] < 1:
            print(f"FAIL canary-not-flagged {sym} (audit would prove nothing)"); fail = 1
        if sym in CANARY_DIV and g["div"] < 1:
            print(f"FAIL canary-div-not-flagged {sym}"); fail = 1
    if len(sys.argv) > 2:  # optional LLVM IR from the same cargo build
        ir = open(sys.argv[2]).read()
        funcs = {m.group(1): m.group(2) for m in
                 re.finditer(r"define[^@]*@(\w+)\([^)]*\)[^{]*\{(.*?)\n\}", ir, re.S)}
        for sym in ALL:
            body = funcs.get(sym)
            if body is None:
                print(f"FAIL missing-ir-function {sym}"); fail = 1; continue
            br = len(re.findall(r"br i1", body))
            dv = len(re.findall(r"\b[us]div\b", body))
            print(f"IRRESULT {sym} br_i1={br} div={dv}")
            if sym in CT and (br != 0 or dv != 0):
                print(f"FAIL ct-ir-not-branchless {sym}"); fail = 1
            if sym in CANARY_BRANCH and br < 1:
                print(f"FAIL canary-ir-not-flagged {sym}"); fail = 1
            if sym in CANARY_DIV and dv < 1:
                print(f"FAIL canary-ir-div-not-flagged {sym}"); fail = 1
    print("ASSEMBLY-AUDIT", "FAIL" if fail else "PASS",
          f"ct={len(CT)} canaries={len(CANARY_BRANCH)+len(CANARY_DIV)} tools=2")
    sys.exit(fail)

if __name__ == "__main__":
    main()
