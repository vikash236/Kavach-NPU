#!/usr/bin/env bash
# Phase 3 Checkpoint 3A: Isolated container capture harness for Head 2A & Head 2B.
# Uses `--internal` Docker bridge (zero external egress, verified before capture)
# and production `fanotify-collector` + `ebpf-collector` (`raw_tp/tcp_probe`).
# Emits synthetic entropy patterns and inert TCP timing payloads ONLY (no real malware/keys).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

IMAGE="victus-builder:latest"
NET_NAME="kavach-phase3-net"
SUBNET="172.30.0.0/24"
SOCK_DIR="/tmp/kavach-phase3"
SCRATCH_ROOT="$HOME/.local/share/kavach_phase3_lab_scratch"
OUT_PATH="$ROOT_DIR/kavach-train/datasets/phase3-lab-traces-v1.json"

KAVACH_BIN="$ROOT_DIR/target/release/kavach-npu"
TRAIN_BIN="$ROOT_DIR/target/release/kavach-train"
EBPF_OBJ="$ROOT_DIR/kavach-ebpf/target/kavach_probes.bpf.o"

for req in "$KAVACH_BIN" "$TRAIN_BIN" "$EBPF_OBJ"; do
  if [[ ! -f "$req" ]]; then
    echo "Missing required build artifact: $req" >&2
    exit 1
  fi
done

mkdir -p "$SOCK_DIR" "$SCRATCH_ROOT"
rm -f "$SOCK_DIR"/*.sock

DAEMON_PID=""
EBPF_PID=""
FAN_PID=""
SRV_CONTAINER=""

cleanup() {
  set +e
  if [[ -n "$SRV_CONTAINER" ]]; then
    docker rm -f "$SRV_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [[ -n "$EBPF_PID" ]]; then
    sudo kill -TERM "$EBPF_PID" >/dev/null 2>&1 || true
    wait "$EBPF_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$FAN_PID" ]]; then
    sudo kill -TERM "$FAN_PID" >/dev/null 2>&1 || true
    wait "$FAN_PID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$DAEMON_PID" ]]; then
    kill -TERM "$DAEMON_PID" >/dev/null 2>&1 || true
    wait "$DAEMON_PID" >/dev/null 2>&1 || true
  fi
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  rm -rf "$SCRATCH_ROOT" "$SOCK_DIR"
}
trap cleanup EXIT

sudo -v

echo "[1/5] Creating isolated --internal Docker network ($NET_NAME, $SUBNET)..."
docker network rm "$NET_NAME" >/dev/null 2>&1 || true
docker network create --driver bridge --internal --subnet "$SUBNET" "$NET_NAME" >/dev/null

echo "[2/5] Verifying zero external egress from inside $NET_NAME..."
EGRESS_OUT=$(docker run --rm --network "$NET_NAME" "$IMAGE" python3 -c '
import socket
errs = []
for label, fn in [
    ("TCP 8.8.8.8:53", lambda: socket.create_connection(("8.8.8.8", 53), timeout=2)),
    ("DNS example.com", lambda: socket.getaddrinfo("example.com", 443)),
]:
    try:
        fn()
        print(f"EGRESS_LEAK:{label}")
        raise SystemExit(2)
    except Exception as e:
        errs.append(f"{label} -> {type(e).__name__}: {e}")
print(" | ".join(errs))
')
echo "  Isolation proof: $EGRESS_OUT"

echo "[3/5] Starting capture-phase3-lab ingest server and production collectors..."
"$TRAIN_BIN" capture-phase3-lab \
  --ebpf-sock "$SOCK_DIR/ebpf.sock" \
  --fanotify-sock "$SOCK_DIR/fanotify.sock" \
  --control-sock "$SOCK_DIR/ctrl.sock" \
  --subnet "$SUBNET" \
  --out "$OUT_PATH" &
DAEMON_PID=$!

for _ in $(seq 1 40); do
  [[ -S "$SOCK_DIR/ctrl.sock" && -S "$SOCK_DIR/ebpf.sock" && -S "$SOCK_DIR/fanotify.sock" ]] && break
  sleep 0.1
done

sudo "$KAVACH_BIN" fanotify-collector --socket "$SOCK_DIR/fanotify.sock" --continuous >/tmp/kavach-phase3-fanotify.log 2>&1 &
FAN_PID=$!
sudo "$KAVACH_BIN" ebpf-collector --obj "$EBPF_OBJ" --socket "$SOCK_DIR/ebpf.sock" --continuous >/tmp/kavach-phase3-ebpf.log 2>&1 &
EBPF_PID=$!
for _ in $(seq 1 30); do
  if grep -q "fanotify_collector_started" /tmp/kavach-phase3-fanotify.log 2>/dev/null \
     && grep -q "ebpf_collector_started" /tmp/kavach-phase3-ebpf.log 2>/dev/null; then
    break
  fi
  sleep 0.2
done
grep -q "fanotify_collector_started" /tmp/kavach-phase3-fanotify.log || { cat /tmp/kavach-phase3-fanotify.log >&2; exit 1; }
grep -q "ebpf_collector_started" /tmp/kavach-phase3-ebpf.log || { cat /tmp/kavach-phase3-ebpf.log >&2; exit 1; }

ctrl_send() {
  python3 - "$SOCK_DIR/ctrl.sock" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
resp = s.recv(4096).decode().strip()
print(resp)
if not resp.startswith("OK"):
    raise SystemExit(1)
PY
}

PROOF_JSON=$(python3 -c '
import json, sys
print(json.dumps({
    "cmd": "isolation_proof",
    "network_name": sys.argv[1],
    "subnet": sys.argv[2],
    "probe_target": "8.8.8.8:53 + example.com",
    "egress_blocked": True,
    "observed_error": sys.argv[3],
}))
' "$NET_NAME" "$SUBNET" "$EGRESS_OUT")
ctrl_send "$PROOF_JSON" >/dev/null

echo "[4/5] Running isolated Head 2A (fanotify) & Head 2B (raw_tp/tcp_probe) sessions..."
SPLITS=(train validation test)

run_head2a_session() {
  local scenario="$1" split="$2" is_mal="$3" is_bhe="$4" idx="$5"
  local sess_id="phase3-${scenario}:sess-${split}-${idx}"
  local wdir="$SCRATCH_ROOT/${scenario}_${split}_${idx}"
  mkdir -p "$wdir"

  local msg
  msg=$(python3 -c 'import json,sys; print(json.dumps({
    "cmd":"begin_session","session_id":sys.argv[1],"scenario":sys.argv[2],"split":sys.argv[3],
    "head":"head2a","is_malicious":sys.argv[4]=="true","is_benign_high_entropy":sys.argv[5]=="true",
    "watch_subdir":sys.argv[6]
  }))' "$sess_id" "$scenario" "$split" "$is_mal" "$is_bhe" "$wdir")
  ctrl_send "$msg" >/dev/null

  # Generate synthetic byte payloads or real compressed tar.gz inside the isolated --internal
  # container and write them directly on the host's `/` vfsmount scratch directory so
  # `FAN_MARK_MOUNT` captures every `FAN_CLOSE_WRITE` through the production collector path.
  docker run --rm --network "$NET_NAME" "$IMAGE" python3 -c '
import io, os, struct, sys, tarfile, time
scen = sys.argv[1]
seed_base = int(time.time() * 1000) & 0xFFFF
plain_block = (b"Project architecture budget invoice report status table \n" * 80)[:4096]
for i in range(6):
    fname = f"sample_{i:02d}.dat"
    if scen == "r1_full_encrypt":
        data = os.urandom(16384)
    elif scen in ("r2_sparse_encrypt", "r3_slow_sparse"):
        parts = []
        for b in range(4):
            take_enc = (b % 2 == 0) if (i % 2 == 0) else (b == 0)
            parts.append(os.urandom(4096) if take_enc else plain_block)
        data = b"".join(parts)
    elif scen == "bio_compressed":
        buf = io.BytesIO()
        lines = [
            f"{seed_base + i}:{j}:user_{j%17}:op=compile:dur_ms={(j*37+i*13)%991}:hash={(j*2654435761)&0xffffffff:08x}\n"
            for j in range(1800)
        ]
        raw_blob = "".join(lines).encode()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo(f"archive_{i}.log")
            ti.size = len(raw_blob)
            tf.addfile(ti, io.BytesIO(raw_blob))
        data = buf.getvalue()
        fname = f"archive_{i:02d}.tar.gz"
    else:
        raise SystemExit(f"unknown head2a scenario: {scen}")
    nb = fname.encode()
    sys.stdout.buffer.write(struct.pack("<II", len(nb), len(data)))
    sys.stdout.buffer.write(nb)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
' "$scenario" | python3 -c '
import os, struct, sys, time
wdir, scen = sys.argv[1], sys.argv[2]
delay = 0.30 if scen == "r3_slow_sparse" else 0.04
buf = sys.stdin.buffer
while True:
    hdr = buf.read(8)
    if not hdr:
        break
    nlen, dlen = struct.unpack("<II", hdr)
    fname = buf.read(nlen).decode()
    data = buf.read(dlen)
    p = os.path.join(wdir, fname)
    with open(p, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    time.sleep(delay)
' "$wdir" "$scenario"

  local cnt
  cnt=$(ctrl_send "{\"cmd\":\"end_session\",\"session_id\":\"$sess_id\"}")
  echo "  $sess_id -> $cnt"
  if [[ "$cnt" == "OK 0" ]]; then
    echo "ERROR: $sess_id captured 0 fanotify samples!" >&2
    cat /tmp/kavach-phase3-fanotify.log >&2 || true
    exit 1
  fi
  rm -rf "$wdir"
}

if [[ "${1:-}" != "--head2b-only" ]]; then
  for split_idx in 0 1 2; do
    sp="${SPLITS[$split_idx]}"
    run_head2a_session "r1_full_encrypt"   "$sp" "true"  "false" "$split_idx"
    run_head2a_session "r2_sparse_encrypt" "$sp" "true"  "false" "$split_idx"
    run_head2a_session "r3_slow_sparse"    "$sp" "true"  "false" "$split_idx"
    run_head2a_session "bio_compressed"    "$sp" "false" "true"  "$split_idx"
  done
fi

run_head2b_session() {
  local scenario="$1" split="$2" is_mal="$3" idx="$4"
  local sess_id="phase3-${scenario}:sess-${split}-${idx}"
  local srv_name="kavach-p3-srv-${scenario}-${split}-${idx}"
  SRV_CONTAINER="$srv_name"

  local msg
  msg=$(python3 -c 'import json,sys; print(json.dumps({
    "cmd":"begin_session","session_id":sys.argv[1],"scenario":sys.argv[2],"split":sys.argv[3],
    "head":"head2b","is_malicious":sys.argv[4]=="true","is_benign_high_entropy":False,
    "watch_subdir":None
  }))' "$sess_id" "$scenario" "$split" "$is_mal")
  ctrl_send "$msg" >/dev/null

  docker run -d --rm --name "$srv_name" --network "$NET_NAME" "$IMAGE" python3 -c '
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 443))
srv.listen(4)
conn, _ = srv.accept()
while True:
    data = conn.recv(4096)
    if not data:
        break
    conn.sendall(data)
conn.close()
srv.close()
' >/dev/null
  local srv_ip
  srv_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$srv_name")

  docker run --rm --network "$NET_NAME" "$IMAGE" python3 -c '
import random, socket, sys, time
ip, scen = sys.argv[1], sys.argv[2]
rng = random.Random(hash((ip, scen)) & 0xFFFFFFFF)
sock = None
for _ in range(20):
    try:
        sock = socket.create_connection((ip, 443), timeout=10)
        break
    except OSError:
        time.sleep(0.1)
if sock is None:
    raise SystemExit(f"failed to connect to {ip}:443")
sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
steps = 96
for t in range(steps):
    if scen == "c1_tight_beacon":
        sz = 1320 if t >= 64 else 128
        dt = 0.16 * rng.uniform(0.92, 1.08)
    elif scen == "c2_moderate_beacon":
        sz = 140
        dt = 0.22 * rng.uniform(0.84, 1.16)
    elif scen == "c3_fast_beacon":
        sz = 256
        dt = 0.13 * rng.uniform(0.95, 1.05)
    elif scen == "bnet_http2_keepalive":
        sz = rng.choice([48, 64, 96, 128])
        dt = 0.18 * rng.uniform(0.55, 1.45)
    elif scen == "bnet_lsp_poll":
        sz = rng.randint(96, 480)
        dt = rng.uniform(0.14, 0.40)
    elif scen == "bnet_tls_burst":
        sz = rng.randint(600, 1400)
        dt = rng.uniform(0.002, 0.008)
    else:
        raise SystemExit(f"unknown head2b scenario: {scen}")
    sock.sendall(b"K" * sz)
    recvd = 0
    while recvd < sz:
        chunk = sock.recv(sz - recvd)
        if not chunk:
            break
        recvd += len(chunk)
    time.sleep(dt)
sock.close()
' "$srv_ip" "$scenario"

  docker rm -f "$srv_name" >/dev/null 2>&1 || true
  SRV_CONTAINER=""
  local cnt
  cnt=$(ctrl_send "{\"cmd\":\"end_session\",\"session_id\":\"$sess_id\"}")
  echo "  $sess_id -> $cnt"
  if [[ "$cnt" == "OK 0" ]]; then
    echo "ERROR: $sess_id captured 0 Head 2B windows!" >&2
    cat /tmp/kavach-phase3-ebpf.log >&2 || true
    exit 1
  fi
}

for split_idx in 0 1 2; do
  sp="${SPLITS[$split_idx]}"
  run_head2b_session "c1_tight_beacon"     "$sp" "true"  "$split_idx"
  run_head2b_session "c2_moderate_beacon"  "$sp" "true"  "$split_idx"
  run_head2b_session "c3_fast_beacon"      "$sp" "true"  "$split_idx"
  run_head2b_session "bnet_http2_keepalive" "$sp" "false" "$split_idx"
  run_head2b_session "bnet_lsp_poll"       "$sp" "false" "$split_idx"
  run_head2b_session "bnet_tls_burst"      "$sp" "false" "$split_idx"
done

echo "[5/5] Finalizing corpus JSON..."
ctrl_send '{"cmd":"finish"}' >/dev/null
wait "$DAEMON_PID"
DAEMON_PID=""
python3 - "$OUT_PATH" <<'PY'
import json, sys, collections
c = json.load(open(sys.argv[1]))
print("Schema:", c["schema_version"], "SHA256:", c["payload_sha256"][:16])
print("Isolation proof:", json.dumps(c["isolation_proof"]))
print(f"Total sessions={len(c['sessions'])} head2a={len(c['head2a_samples'])} head2b={len(c['head2b_samples'])}")
by_scen = collections.defaultdict(list)
for s in c["sessions"]:
    by_scen[(s["head"], s["scenario"])].append(s)
for (head, scen), rows in sorted(by_scen.items()):
    tot = sum(r["sample_count"] for r in rows)
    esc = sum(r["escalated_count"] for r in rows)
    splits = {r["split"]: r["sample_count"] for r in rows}
    if head == "head2a":
        hmin = min((r["raw_shannon_min"] for r in rows if r["raw_shannon_min"] is not None), default=None)
        hmax = max((r["raw_shannon_max"] for r in rows if r["raw_shannon_max"] is not None), default=None)
        print(f"  {head} | {scen:22s} | n={tot:3d} {splits} | shannon=[{hmin}, {hmax}]")
    else:
        dtmin = min((r["mean_dt_ms_min"] for r in rows if r["mean_dt_ms_min"] is not None), default=None)
        dtmax = max((r["mean_dt_ms_max"] for r in rows if r["mean_dt_ms_max"] is not None), default=None)
        cmin = min((r["mean_cv_min"] for r in rows if r["mean_cv_min"] is not None), default=None)
        cmax = max((r["mean_cv_max"] for r in rows if r["mean_cv_max"] is not None), default=None)
        print(f"  {head} | {scen:22s} | n={tot:3d} esc={esc:2d} {splits} | dt_ms=[{dtmin}, {dtmax}] cv=[{cmin}, {cmax}]")
PY
echo "Done: $OUT_PATH"
