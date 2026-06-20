# usbliter8-patchfinder

arm64e kernelcache and iBoot patchfinder for A12/A13 jailbreak research, built on top of the [usbliter8](https://github.com/prdgmshift/usbliter8) BootROM exploit.

Finds 20 kernel patch targets automatically in ~6 seconds with zero hardcoded offsets. Tested on iOS 17.0 and iOS 27.0 beta kernelcaches for iPhone 11 (A13/T8030).

## Tools

### kernel_patchfinder.py

Full arm64e kernelcache patchfinder. Builds VA-aware ADRP index + BL index for O(1) lookups, finds `_panic` via caller analysis, then locates all patch targets through string xrefs, BL histogram heuristics, and raw instruction pattern matching.

```
$ python3 kernel_patchfinder.py kernelcache.raw

iOS 17.0: 20 targets found in 5.4s
iOS 27.0: 20 targets found in 7.8s
```

**Targets found:**

| Target | Method |
|--------|--------|
| PE_i_can_has_debugger | Global variable tracing + BL histogram |
| AMFIIsCDHashInTrustCache | Instruction pattern (MOV X19,X2 / STP XZR / MOV X2,SP / BL / CBNZ) |
| bsd_init | String xref: "rootvp not authenticated" |
| SecureRootName | String xref |
| load_dylinker | String xref: "/usr/lib/dyld" |
| imageboot | String xref: "imageboot_needed" |
| cs_enforcement | String xref: "cs_enforcement_disable" |
| get_task_allow | String xref |
| developer_mode | String xref |
| task_for_pid | String xref: "proc_ro_ref_task" |
| vm_map_protect | String xref: "vm_map_protect(" panic string |
| vm_fault_enter | Instruction pattern: LDR [X,#0x20/#0x28] + TBZ #3 + MOV #0 + B |
| apfs_mount | String xref: "apfs_vfsop_mount" |
| apfs_graft | String xref |
| nvram_verify | String xref: "nvram-proxy-data" |
| mac_policy | BL frequency heuristic + page string check |
| dounmount | BL caller count heuristic |
| launch_constraints | String xref: "com.apple.private.amfi.can-execute-cdhash" |
| debug_enabled_init | String xref: "debug-enabled" |
| _panic | Most-called function with "@%s:%d" format strings |

### iboot_patcher.py

Patches decrypted iBoot binaries for A13. Automatically finds and patches:

- **image4 callback bypass** — NOP b.ne + MOV X0, #0 (disables signature verification)
- **CTRR lockdown skip** — NOPs MSR to CTRR_CTL_EL2 and CTRR_LOCK_EL2 (keeps kernel text writable)
- **Boot-args override** — Redirects ADRP+ADD to custom boot-args string

```
$ python3 iboot_patcher.py iboot.raw iboot_patched.raw --mode ibec

=== iBoot Patcher (mode=ibec, base=0x870000000) ===
  image4 callback bypass: 2 patches
  CTRR lockdown NOP: 3 patches
  boot-args redirect: 9 patches
  14 patches applied
```

### orchestrator.py

Unified Mac-side tool for the usbliter8 exploit workflow:

- `monitor` — Watch RP2350 serial port for exploit status
- `info` / `test` — Device identification and handler verification
- `read` / `write` / `dump` — Arbitrary memory access on PWND device
- `boot` — Load raw iBoot/PongoOS image
- `pongo` — PongoOS command shell with KPF/ramdisk upload

### dfu_probe.py

USB DFU research probe for Apple devices. Enumerates descriptors, sweeps bRequest/wValue, measures timing.

## Requirements

```
pip install capstone pyusb pyserial
brew install libusb  # for pyusb backend
```

## Research context

This project is part of research into the [usbliter8](https://ps.tc/pages/blog-usbliter8.html) A12/A13 SecureROM exploit disclosed June 18, 2026 by Paradigm Shift. The patchfinder design is inspired by [vphone-cli](https://github.com/MatthewPierson/vphone-cli)'s FirmwarePatcher framework (Capstone-based semantic pattern matching).

Key insight: **CTRR is locked by iBoot, not BootROM.** With usbliter8 providing BootROM code execution, a patched iBoot can skip CTRR lockdown entirely, making kernel text writable and enabling classic NOP-style patches on arm64e.

For research purposes only.

## License

MIT
