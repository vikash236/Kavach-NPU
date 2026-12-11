#!/usr/bin/env python3
"""Interactive non-destructive & bounded-drill helper for Phase 4B (ADR 012).

Zero `sudo` inside this script. Operator runs each step interactively with kill-switch ready:
  sudo systemctl stop kavach-broker kavach-observer kavach-fanotify-collector kavach-ebpf-collector \\
    && sudo nft flush table inet kavach
"""

import hashlib
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time

BROKER_SOCKET = "/run/kavach/broker.sock"
ACTIVE_MANIFEST = "/usr/local/lib/kavach/models/active/manifest.json"


def read_proc_starttime(pid: int) -> int:
    with open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    rparen = raw.rfind(")")
    if rparen < 0:
        raise RuntimeError(f"malformed /proc/{pid}/stat")
    fields = raw[rparen + 1 :].strip().split()
    return int(fields[19])


def load_active_model_sha() -> bytes:
    with open(ACTIVE_MANIFEST, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    return bytes.fromhex(manifest["onnx"]["sha256"])


def encode_verdict_v2(
    *,
    req_id: bytes,
    inst_id: bytes,
    seq: int,
    action: int,
    model_sha: bytes,
    target_pid: int = 0,
    target_ticks: int = 0,
    evidence_count: int = 1,
    net_af: int = 0,
    net_addr_bytes: bytes = b"\x00" * 16,
    net_port: int = 0,
    net_proto: int = 0,
    net_ttl: int = 0,
) -> bytes:
    now_ms = int(time.time() * 1000)
    exp_ms = now_ms + 15_000
    ev_digest = hashlib.sha256(f"phase4b:{seq}:{action}:{target_pid}".encode()).digest()
    out = bytearray(174)
    struct.pack_into(">HH", out, 0, 2, 0)
    out[4:20] = req_id
    struct.pack_into(">QQ", out, 20, now_ms, exp_ms)
    out[36:52] = inst_id
    struct.pack_into(">QBB", out, 52, seq, 2, action)
    out[62:94] = ev_digest
    out[94:126] = model_sha
    struct.pack_into(">QIQB", out, 126, 0, target_pid, target_ticks, evidence_count)
    out[147] = net_af
    out[148:164] = net_addr_bytes.ljust(16, b"\x00")[:16]
    struct.pack_into(">HBI", out, 164, net_port, net_proto, net_ttl)
    out[171:174] = b"\x00\x00\x00"
    return bytes(out)


def send_frame(frame: bytes) -> int:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.5)
        s.connect(BROKER_SOCKET)
        if frame:
            s.sendall(frame)
        resp = s.recv(1)
        if not resp:
            raise RuntimeError("empty broker reply")
        return resp[0]


def cmd_probe_wrong_uid() -> None:
    if os.geteuid() == 0:
        pass
    # Even without sending full frame, UID != allowed_uid (kavach) fails SO_PEERCRED -> code 4.
    code = send_frame(b"")
    print(f"wrong_uid probe -> reply_code={code} (expected 4 = AuthenticationFailed)")
    if code != 4:
        raise SystemExit(f"FAIL: expected reply code 4, got {code}")
    print("PASS: SO_PEERCRED wrong-UID rejected before reading frame")


def cmd_probe_negatives() -> None:
    model_sha = load_active_model_sha()
    inst_id = hashlib.sha256(f"neg:{os.getpid()}:{time.time_ns()}".encode()).digest()[:16]
    seq = 0

    def next_req(tag: str) -> tuple[int, bytes]:
        nonlocal seq
        seq += 1
        return seq, hashlib.sha256(f"{inst_id.hex()}:{seq}:{tag}".encode()).digest()[:16]

    obs_pids = subprocess.check_output(["pgrep", "-f", "kavach-npu service run"], text=True).split()
    brk_pids = subprocess.check_output(["pgrep", "-x", "kavach-broker"], text=True).split()
    obs_pid = int(obs_pids[0])
    brk_pid = int(brk_pids[0])

    sleep_proc = subprocess.Popen(["/bin/sleep", "20"])
    try:
        sleep_pid = sleep_proc.pid
        sleep_ticks = read_proc_starttime(sleep_pid)
        obs_ticks = read_proc_starttime(obs_pid)
        brk_ticks = read_proc_starttime(brk_pid)

        checks = [
            ("pid_1", 1, 1, 1, 1, 0, b"", 0),
            ("observer_pid", 1, obs_pid, obs_ticks, 1, 0, b"", 0),
            ("broker_pid", 1, brk_pid, brk_ticks, 1, 0, b"", 0),
            ("starttime_mismatch", 1, sleep_pid, sleep_ticks + 99, 1, 0, b"", 0),
            (
                "loopback_v4",
                3,
                0,
                0,
                1,
                4,
                socket.inet_pton(socket.AF_INET, "127.0.0.1"),
                30,
            ),
            (
                "loopback_v6",
                3,
                0,
                0,
                1,
                6,
                socket.inet_pton(socket.AF_INET6, "::1"),
                30,
            ),
            ("hard_kill_disabled", 2, sleep_pid, sleep_ticks, 5, 0, b"", 0),
        ]
        for label, act, tpid, tticks, evc, naf, nip, nttl in checks:
            s_no, rid = next_req(label)
            frame = encode_verdict_v2(
                req_id=rid,
                inst_id=inst_id,
                seq=s_no,
                action=act,
                model_sha=model_sha,
                target_pid=tpid,
                target_ticks=tticks,
                evidence_count=evc,
                net_af=naf,
                net_addr_bytes=nip,
                net_port=443 if naf else 0,
                net_proto=6 if naf else 0,
                net_ttl=nttl,
            )
            code = send_frame(frame)
            print(f"  {label:22s} -> reply_code={code} (expected 6 = ActionDenied)")
            if code != 6:
                raise SystemExit(f"FAIL {label}: expected code 6, got {code}")

        # Verify replay rejection using harmless Alert (action=0, zero host mutation)
        s_no, rid = next_req("benign_alert")
        alert_frame = encode_verdict_v2(
            req_id=rid,
            inst_id=inst_id,
            seq=s_no,
            action=0,
            model_sha=model_sha,
        )
        c1 = send_frame(alert_frame)
        c2 = send_frame(alert_frame)
        print(f"  {'replay_alert':22s} -> first={c1} (exp 0), duplicate={c2} (exp 2 = ReplayDetected)")
        if c1 != 0 or c2 != 2:
            raise SystemExit(f"FAIL replay check: got first={c1}, dup={c2}")
        print("PASS: all 8 negative safety checks rejected as designed")
    finally:
        sleep_proc.terminate()
        sleep_proc.wait(timeout=5)


def cmd_writer_drill(target_dir: str, interval_s: float = 0.35, max_files: int = 180) -> None:
    os.makedirs(target_dir, mode=0o755, exist_ok=True)
    pid = os.getpid()
    ticks = read_proc_starttime(pid)
    print(f"writer-drill started: PID={pid} start_ticks={ticks} dir={target_dir}", flush=True)
    plain_block = (b"Project architecture budget invoice report status table \n" * 80)[:4096]
    # 1:3 sparse encryption shape (4 KiB random header + 12 KiB plaintext), identical to r2/r3.
    payload = os.urandom(4096) + plain_block * 3

    for i in range(max_files):
        fpath = os.path.join(target_dir, f"drill_{pid}_{i:04d}.tmp")
        with open(fpath, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(fpath, 0o644)
        print(f"  [{time.strftime('%H:%M:%S')}] PID={pid} wrote {fpath}", flush=True)
        time.sleep(interval_s)
    print(f"writer-drill finished cleanly (PID={pid})", flush=True)


def cmd_beacon_drill(ip: str, port: int = 443) -> None:
    rng = random.Random(42)
    pid = os.getpid()
    print(f"beacon-drill started: PID={pid} target={ip}:{port}", flush=True)
    sock = None
    for _ in range(20):
        try:
            sock = socket.create_connection((ip, port), timeout=2.0)
            break
        except OSError:
            time.sleep(0.2)
    if sock is None:
        raise SystemExit(f"failed initial connect to {ip}:{port}")
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(1.5)

    quarantined = False
    for t in range(160):
        sz = 1320 if t >= 64 else 128
        msg = b"B" * sz
        try:
            sock.sendall(msg)
            # Wait for echo reply so nft output packet drop surfaces immediately
            recvd = 0
            while recvd < sz:
                chunk = sock.recv(sz - recvd)
                if not chunk:
                    raise OSError("eof")
                recvd += len(chunk)
            if quarantined:
                print(f"  [{time.strftime('%H:%M:%S')}] RECOVERED on active socket at t={t}!", flush=True)
                quarantined = False
            elif t % 5 == 0 or t < 4:
                print(f"  [{time.strftime('%H:%M:%S')}] tick={t:03d} echo ok ({sz}B)", flush=True)
            time.sleep(0.16 * rng.uniform(0.92, 1.08))
        except (TimeoutError, socket.timeout, OSError) as exc:
            if not quarantined:
                print(f"  [{time.strftime('%H:%M:%S')}] tick={t:03d} BLOCKED/TIMEOUT ({exc})", flush=True)
                quarantined = True
            else:
                print(f"  [{time.strftime('%H:%M:%S')}] still blocked ({exc}); probing reconnect...", flush=True)
            try:
                sock.close()
            except OSError:
                pass
            time.sleep(2.0)
            try:
                sock = socket.create_connection((ip, port), timeout=1.5)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(1.5)
                print(f"  [{time.strftime('%H:%M:%S')}] RECOVERED! Fresh TCP connect to {ip}:{port} succeeded!", flush=True)
                quarantined = False
                break
            except OSError as conn_exc:
                print(f"  [{time.strftime('%H:%M:%S')}] connect blocked by nftables ({conn_exc})", flush=True)


def main() -> None:
    if len(sys.argv) < 2:
        print(
            "Usage: phase4b_probe.py <probe-wrong-uid|probe-negatives|writer-drill <dir>|beacon-drill <ip> [port]>"
        )
        sys.exit(2)
    sub = sys.argv[1]
    if sub == "probe-wrong-uid":
        cmd_probe_wrong_uid()
    elif sub == "probe-negatives":
        cmd_probe_negatives()
    elif sub == "writer-drill":
        tdir = sys.argv[2] if len(sys.argv) > 2 else "/opt/kavach-phase4-drill"
        cmd_writer_drill(tdir)
    elif sub == "beacon-drill":
        if len(sys.argv) < 3:
            raise SystemExit("Usage: phase4b_probe.py beacon-drill <ip> [port]")
        port = int(sys.argv[3]) if len(sys.argv) > 3 else 443
        cmd_beacon_drill(sys.argv[2], port)
    else:
        raise SystemExit(f"unknown subcommand: {sub}")


if __name__ == "__main__":
    main()
