# Verdict IPC Wire Schema v2

**Governing ADRs:** ADR 003, ADR 006, and ADR 012.  
**Transport:** Authenticated `AF_UNIX` stream (`LISTEN_FDS` + `SO_PEERCRED` in Linux Phase 4).  
**Wire Size:** Exactly **174 bytes**, big-endian fixed-width binary framing. No Rust memory layout is used as serialization.

| Offset | Size | Field | Type and Validity |
|---:|---:|---|---|
| 0 | 2 | `major` | `u16`; broker accepts only supported major `2`. |
| 2 | 2 | `minor` | `u16`; `0` in v2.0. |
| 4 | 16 | `request_id` | 128-bit cryptographically random nonce; retained in replay cache through expiry + 60s. |
| 20 | 8 | `issued_at_unix_ms` | `u64`; must not exceed `expires_at_unix_ms`. |
| 28 | 8 | `expires_at_unix_ms` | `u64`; maximum 30,000 ms after `issued_at_unix_ms`. |
| 36 | 16 | `detector_instance_id` | 128-bit authenticated detector instance identifier bound to peer connection. |
| 52 | 8 | `connection_seq` | `u64`; strictly monotonic (`>= 1`) per authenticated connection. |
| 60 | 1 | `platform_kind` | `u8`: `1 = WindowsFiletime`, `2 = LinuxProcStartTicks`; other values invalid. |
| 61 | 1 | `requested_action` | `u8`: `0 = Alert`, `1 = SuspendAndAlert`, `2 = HardKill`, `3 = QuarantineNetwork`, `4 = SuspendAndQuarantine`. |
| 62 | 32 | `evidence_digest` | SHA-256 of immutable evidence record. |
| 94 | 32 | `model_bundle_sha256` | SHA-256 of the ADR 004 verified model bundle. |
| 126 | 8 | `policy_generation` | `u64`; must match broker active policy generation. |
| 134 | 4 | `target_process_id` | `u32`; nonzero for process actions (`1, 2, 4`). |
| 138 | 8 | `target_start_ticks` | `u64`; nonzero for process actions (`1, 2, 4`); `/proc/<pid>/stat` field 22 on Linux. |
| 146 | 1 | `corroborating_evidence_count` | `u8`; hard-kill requires configured minimum (`>= 3`). |
| 147 | 1 | `net_af` | `u8`: `0 = None`, `4 = IPv4`, `6 = IPv6`; nonzero required for network actions (`3, 4`). |
| 148 | 16 | `net_addr` | IPv4 in `0..4` (tail zeroed), IPv6 in `0..16`, or all zeros when `net_af == 0`. |
| 164 | 2 | `net_port` | `u16`; destination port (`0` = any). |
| 166 | 1 | `net_protocol` | `u8`; `0` = any, `6` = TCP, `17` = UDP; other values invalid when `net_af != 0`. |
| 167 | 4 | `net_ttl_seconds` | `u32`; `1..=3600` when `net_af != 0`, `0` when `net_af == 0`. |
| 171 | 3 | `reserved` | `[u8; 3]`; must be `[0, 0, 0]`. |

## Security Rules

1. `SO_PEERCRED` peer UID verification supplies connection authentication; payload fields alone are never trusted.
2. Linux containment brokers reject any request where `platform_kind != LinuxProcStartTicks`.
3. Every network quarantine rule carries a kernel-enforced `net_ttl_seconds` (`1..=3600`) so broker crash or `SIGKILL` cannot permanently disconnect host networking.
