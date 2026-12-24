# `/dev/klog` Concurrency Findings on PS5 (Phase 0 Verification)

- **Target Hardware:** PlayStation 5 (jailbroken), Firmware **13.60**
- **SDK:** `renan-marcel/PS5_PayloadSDK` (`a213f3340cf0ba6e5b25783ed267be86cc43f6ae`)
- **Date:** 2026-12-24
- **Probe Method:** Minimal C payload (`klog-probe.elf`) opening `/dev/klog` with `O_RDONLY | O_NONBLOCK` twice in the same process, emitting 20 numbered lines (`KLOG_PROBE_SEQ=01..20`) via `klog_printf`, and comparing reception between `ps5-logd.elf` (`:9100`) and `ps5-crashd.elf` (`:9098`).

---

## Measured Results

### 1. Same-Process Double `open("/dev/klog", O_RDONLY | O_NONBLOCK)` (no other reader running)

```text
open1_fd=7 open1_errno=0 (No error)
open2_fd=-1 open2_errno=16 (Device busy)
emitted_lines=20
```

- **Finding:** FreeBSD's `logopen()` exclusive single-reader lock is enforced on PS5 FW 13.60. Even within the same process, a second `open()` immediately fails with **`errno = 16` (`EBUSY` — Device busy)**.

### 2. Two-Process Contention (`ps5-logd.elf` holding `/dev/klog` open + `ps5-crashd.elf` & `klog-probe.elf`)

```text
klog-probe.elf:
  open1_fd=-1 open1_errno=16 (Device busy)
  open2_fd=-1 open2_errno=16 (Device busy)
  emitted_lines=20

ps5-logd.elf (:9100):
  klog_available = true
  KLOG_PROBE_SEQ lines received = 20 / 20 (0 lost)

ps5-crashd.elf (:9098):
  klog_available = false
  ps5_crash_klog_tail -> isError: true ("Failed to open/read /dev/klog (errno=16)")
  KLOG_PROBE_SEQ lines received = 0 / 20 (20 / 20 lost — 100% loss)
```

### 3. Release on Close

- Immediately after stopping `ps5-logd.elf`, `/dev/klog` became available again and `ps5-crashd.elf` read all `20 / 20` emitted lines with zero errors.

---

## Conclusion

The conflict is **100% confirmed** on real PS5 hardware (FW 13.60): `/dev/klog` strictly allows **one** open reader at a time (`EBUSY = 16`). Running both `ps5-logd.elf` and `ps5-crashd.elf` simultaneously blinds the second daemon completely and guarantees missed `SIGSEGV`/`SIGBUS`/`panic` events.

**Architectural Decision:** Unify crash detection, crash report buffering, and `/dev/klog` draining under a single owner (`ps5-log-mcp` `v0.2.0` on port `:9100`) and deprecate standalone `ps5-crashd.elf` in `ps5-crash-mcp` `v0.2.0`.
