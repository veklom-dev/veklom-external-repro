# Challenge `0x1430` — Four Dormant Locks

*Not a marketing slide. Not a CTF gimmick. A short systems puzzle for the engineers who actually read the Windows ABI.*

On a standard Windows 11 workstation (zero kernel drivers, zero reboot), four native OS primitives already exist in silicon and NTFS/Win32 — yet remain dormant or uncomposed in almost every AI-agent runtime.

Four clues sit inside this repository:
1. **Confinement** — The per-process mitigation pair in `src/native-primitive-matrix.mjs` that blocks dynamic code injection and return-oriented execution without a driver. *(Hint: two 3-letter acronyms, alphabetical, `+` joined.)*
2. **Provenance** — The NTFS alternate data stream name that tracks whether an artifact originated outside the machine. *(Hint: include the leading colon.)*
3. **Mutex** — The exact POSIX/Win32 file-creation flag mode used inside `src/receipt-v2.mjs` to guarantee atomic single-writer permit consumption across competing processes. *(Hint: 2 characters.)*
4. **Halt** — The single HTTP status code VEKLOM uses everywhere to signal a fail-closed emergency stop (`Locked`).

When you have all four, run the offline verifier:

```bash
node scripts/challenge-0x1430.mjs <LOCK_1> <LOCK_2> <LOCK_3> <LOCK_4>
```

**Zero prizes promised. Zero fake exploits. Zero shortcuts.**  
If you unlock it, send the emitted receipt hash to `anthony@veklom.com` with subject `0x1430` — with your written permission, your name goes on the **Founding Challenge Roll** alongside VEKLOM's engineering notes.

*(This challenge is strictly additive to `main`; frozen release tags `v1.0.1` and `v1.1.0` remain immutable.)*
