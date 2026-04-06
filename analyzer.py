import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime

import numpy as np
import pyshark

"""
VNC/RFB exfiltration-oriented monitor (demo-friendly).

- Flow-aware (per TCP 5-tuple)
  - Correct server/client direction using port roles
  - Suppresses normal interactive activity
  - Alerts on sustained "data leaving the PC" patterns (server->client dominant)

Output is newline-delimited JSON (JSONL) written to ALERTS_PATH.
"""

# =========================
# Demo configuration (edit)
# =========================
INTERFACE = "4"
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"
VNC_PORTS = [5900]  # add 5901,5902... if needed
WINDOW_SECONDS = 6.0
ALERTS_PATH = "alerts.jsonl"

# Noise controls (reduce false positives)
WARMUP_WINDOWS = 2
MIN_PACKETS = 15
MIN_BYTES = 8000
REQUIRE_CONSECUTIVE = 2
COOLDOWN_SECONDS = 20.0

# Exfil-oriented thresholds (tune for your demo network/VNC quality)
EXFIL_MIN_S2C_BYTES = 60_000
EXFIL_MIN_RATIO_S2C_TO_C2S = 3.0
EXFIL_MAX_C2S_PPS = 8.0
EXFIL_MIN_PPS = 120.0           # helps trigger on text-heavy scrolling (many small updates)
EXFIL_MIN_LARGE_PKTS = 8        # number of >=1200B packets in window
QUIET_PPS = 8.0                 # below this, treat as idle/quiet and reset anomaly streaks


def _safe_int(x, default: int = 0) -> int:
    try:
        return int(x)
    except Exception:
        return default


def _safe_float(x, default: float = 0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default


def _get_ip(packet) -> tuple[str | None, str | None]:
    if hasattr(packet, "ip"):
        return getattr(packet.ip, "src", None), getattr(packet.ip, "dst", None)
    if hasattr(packet, "ipv6"):
        return getattr(packet.ipv6, "src", None), getattr(packet.ipv6, "dst", None)
    return None, None


def _get_tcp_ports(packet) -> tuple[int | None, int | None]:
    if not hasattr(packet, "tcp"):
        return None, None
    sp = _safe_int(getattr(packet.tcp, "srcport", None), default=0)
    dp = _safe_int(getattr(packet.tcp, "dstport", None), default=0)
    if sp == 0 or dp == 0:
        return None, None
    return sp, dp


def _flow_key(packet) -> tuple[str, str, int, int] | None:
    src_ip, dst_ip = _get_ip(packet)
    src_p, dst_p = _get_tcp_ports(packet)
    if not src_ip or not dst_ip or src_p is None or dst_p is None:
        return None
    return (src_ip, dst_ip, src_p, dst_p)


def _infer_server_endpoint(packet, vnc_ports: set[int]) -> tuple[str, int] | None:
    """
    Infer VNC server endpoint using port roles:
    - dst port is a VNC port => dst is server
    - src port is a VNC port => src is server
    """
    src_ip, dst_ip = _get_ip(packet)
    src_p, dst_p = _get_tcp_ports(packet)
    if not src_ip or not dst_ip or src_p is None or dst_p is None:
        return None
    if dst_p in vnc_ports:
        return (dst_ip, dst_p)
    if src_p in vnc_ports:
        return (src_ip, src_p)
    return None


def analyze_window(packets, *, server_endpoint: tuple[str, int] | None):
    packet_sizes: list[int] = []
    timestamps: list[float] = []
    bytes_server_to_client = 0
    bytes_client_to_server = 0
    pkts_server_to_client = 0
    pkts_client_to_server = 0
    large_packet_count = 0

    server_ip = server_endpoint[0] if server_endpoint else None

    for packet in packets:
        try:
            size = _safe_int(getattr(packet, "length", None), default=0)
            if size <= 0:
                continue
            packet_sizes.append(size)

            ts = _safe_float(getattr(packet, "sniff_timestamp", None), default=0.0)
            if ts > 0:
                timestamps.append(ts)

            src_ip, _ = _get_ip(packet)
            if server_ip and src_ip == server_ip:
                bytes_server_to_client += size
                pkts_server_to_client += 1
            else:
                bytes_client_to_server += size
                pkts_client_to_server += 1

            if size >= 1200:
                large_packet_count += 1
        except Exception:
            continue

    if len(timestamps) > 1:
        duration = max(timestamps) - min(timestamps)
        inter_arrivals = np.diff(sorted(timestamps))
        iat_mean = float(np.mean(inter_arrivals)) if len(inter_arrivals) else 0.0
        iat_std = float(np.std(inter_arrivals)) if len(inter_arrivals) else 0.0
    else:
        duration = 0.0
        iat_mean = 0.0
        iat_std = 0.0

    total_packets = len(packet_sizes)
    total_bytes = int(sum(packet_sizes))

    avg_packet_size = float(np.mean(packet_sizes)) if packet_sizes else 0.0
    std_packet_size = float(np.std(packet_sizes)) if packet_sizes else 0.0
    packets_per_sec = (total_packets / duration) if duration > 0 else 0.0
    throughput = (total_bytes / duration) if duration > 0 else 0.0

    if bytes_client_to_server > 0:
        traffic_ratio = bytes_server_to_client / bytes_client_to_server
    else:
        traffic_ratio = float("inf") if bytes_server_to_client > 0 else 0.0

    return {
        "Total Packets": total_packets,
        "Total Bytes": total_bytes,
        "Bytes Server->Client": bytes_server_to_client,
        "Bytes Client->Server": bytes_client_to_server,
        "Packets Server->Client": pkts_server_to_client,
        "Packets Client->Server": pkts_client_to_server,
        "Traffic Ratio (S->C / C->S)": traffic_ratio,
        "Average Packet Size": avg_packet_size,
        "Packet Size Std Dev": std_packet_size,
        "IAT Mean (s)": iat_mean,
        "IAT Std Dev (s)": iat_std,
        "Packets Per Second": packets_per_sec,
        "Throughput (Bytes per Second)": throughput,
        "Large Packet Count": large_packet_count,
    }


def exfil_detector(
    features,
    *,
    min_s2c_bps: float,
    min_ratio_s2c_to_c2s: float,
    max_c2s_pps: float,
    min_s2c_bytes: int,
    min_pps: float,
    min_large_pkts: int,
):
    """
    Exfil-oriented heuristic for VNC/RFB:
    Treat "data leaving the PC" as sustained server->client dominance with low interaction.
    This aims to reduce false positives from normal interactive use.
    """
    triggered: list[str] = []

    s2c_bytes = float(features.get("Bytes Server->Client", 0))
    c2s_bytes = float(features.get("Bytes Client->Server", 0))
    s2c_bps = float(features.get("Throughput (Bytes per Second)", 0))
    ratio = float(features.get("Traffic Ratio (S->C / C->S)", 0))

    # Approx packet-rate per direction.
    total_pps = float(features.get("Packets Per Second", 0))
    total_pkts = float(features.get("Total Packets", 0))
    c2s_pkts = float(features.get("Packets Client->Server", 0))
    c2s_pps = (c2s_pkts / total_pkts) * total_pps if total_pkts > 0 else 0.0

    pps = float(features.get("Packets Per Second", 0))
    large_pkts = int(features.get("Large Packet Count", 0))

    # Condition A: "data leaving PC" via bytes (with minimum activity rate)
    # OR via many update packets (text-heavy screens compress well).
    cond_a = (
        (s2c_bytes >= float(min_s2c_bytes) and pps >= float(min_pps))
        or (pps >= float(min_pps) and large_pkts >= int(min_large_pkts))
    )
    if s2c_bytes >= float(min_s2c_bytes):
        triggered.append(f"S->C bytes window >= {min_s2c_bytes} (got {int(s2c_bytes)})")
    elif pps >= float(min_pps) and large_pkts >= int(min_large_pkts):
        triggered.append(f"High update rate (pps>={min_pps:.0f} & large_pkts>={min_large_pkts}) (got pps={pps:.0f}, large={large_pkts})")

    if min_s2c_bps > 0 and s2c_bps >= float(min_s2c_bps):
        triggered.append(f"S->C throughput proxy >= {min_s2c_bps:.0f} B/s (got {s2c_bps:.0f} B/s)")
    if ratio >= float(min_ratio_s2c_to_c2s):
        triggered.append(f"S->C/C->S ratio >= {min_ratio_s2c_to_c2s:.1f} (got {ratio:.1f})")
    if c2s_pps <= float(max_c2s_pps):
        triggered.append(f"Low interaction (C->S pps <= {max_c2s_pps:.2f}, got {c2s_pps:.2f})")

    # Require 3 conditions total, and must include condition A.
    # (Throughput is optional in demo mode; bytes can be low for text-heavy screens.)
    is_alert = cond_a and (len(triggered) >= 3)
    score = 8 if is_alert else 0
    severity = "High" if is_alert else "Low"
    anomaly_type = "VNC Exfil-like Pattern"
    return is_alert, score, triggered if is_alert else [], anomaly_type, severity


def print_stats(features, score=None, rules=None):
    print("\n==============================================")
    print("Timestamp:", datetime.now())
    print("==============================================")
    for key, value in features.items():
        print(f"{key:35}: {round(value, 2)}")
    print("----------------------------------------------")

    if score is not None:
        print("Detection Score:", score)
        print("Triggered Rules:", rules)
    print("==============================================\n")


def _bpf_for_ports(ports: list[int]) -> str:
    if len(ports) == 1:
        return f"tcp port {ports[0]}"
    joined = " or ".join(str(p) for p in ports)
    return f"tcp and (port {joined})"


def main():
    vnc_ports = set(VNC_PORTS)
    bpf = _bpf_for_ports(VNC_PORTS)

    print("VNC Exfil Monitor (demo mode)")
    print(f"- Interface: {INTERFACE}")
    print(f"- Ports: {VNC_PORTS}")
    print(f"- Window: {WINDOW_SECONDS}s (per flow)")
    print(f"- Output: {os.path.abspath(ALERTS_PATH)}")
    print(f"- BPF: {bpf}\n")

    capture = pyshark.LiveCapture(interface=INTERFACE, bpf_filter=bpf, tshark_path=TSHARK_PATH)

    flow_packets: dict[tuple[str, str, int, int], deque] = defaultdict(deque)
    flow_start: dict[tuple[str, str, int, int], float] = {}
    flow_server: dict[tuple[str, str, int, int], tuple[str, int] | None] = {}

    warmup_counts: dict[tuple[str, str, int, int], int] = defaultdict(int)
    consecutive_anomalies: dict[tuple[str, str, int, int], int] = defaultdict(int)
    last_alert_time: dict[tuple[str, str, int, int], float] = {}

    try:
        for packet in capture.sniff_continuously():
            fk = _flow_key(packet)
            if fk is None:
                continue

            if fk not in flow_start:
                flow_start[fk] = time.time()
                flow_server[fk] = _infer_server_endpoint(packet, vnc_ports)
            elif flow_server.get(fk) is None:
                flow_server[fk] = _infer_server_endpoint(packet, vnc_ports) or flow_server.get(fk)

            flow_packets[fk].append(packet)
            if (time.time() - flow_start[fk]) < WINDOW_SECONDS:
                continue

            packets = list(flow_packets[fk])
            server_ep = flow_server.get(fk)
            features = analyze_window(packets, server_endpoint=server_ep)

            # Skip tiny/noisy windows (helps avoid false positives).
            if features["Total Packets"] < MIN_PACKETS or features["Total Bytes"] < MIN_BYTES:
                warmup_counts[fk] += 1
                flow_packets[fk].clear()
                flow_start[fk] = time.time()
                continue

            # Warm-up windows per flow (learn normal VNC characteristics first).
            if warmup_counts[fk] < WARMUP_WINDOWS:
                warmup_counts[fk] += 1
                flow_packets[fk].clear()
                flow_start[fk] = time.time()
                continue

            now = time.time()
            in_cooldown = (now - last_alert_time.get(fk, 0.0)) < COOLDOWN_SECONDS

            is_alert, score, rules, anomaly_type, severity = exfil_detector(
                features,
                min_s2c_bps=0.0,  # keep demo simple; we use bytes/ratio/interaction gating
                min_ratio_s2c_to_c2s=EXFIL_MIN_RATIO_S2C_TO_C2S,
                max_c2s_pps=EXFIL_MAX_C2S_PPS,
                min_s2c_bytes=EXFIL_MIN_S2C_BYTES,
                min_pps=EXFIL_MIN_PPS,
                min_large_pkts=EXFIL_MIN_LARGE_PKTS,
            )

            # Quiet-state reset: once traffic drops, stop streaks quickly.
            if float(features.get("Packets Per Second", 0.0)) < QUIET_PPS:
                consecutive_anomalies[fk] = 0
                flow_packets[fk].clear()
                flow_start[fk] = time.time()
                continue

            # Additional suppression: if user is actively interacting (scroll/typing), don't count it.
            total_pps = float(features.get("Packets Per Second", 0))
            total_pkts = float(features.get("Total Packets", 0))
            c2s_pkts = float(features.get("Packets Client->Server", 0))
            c2s_pps = (c2s_pkts / total_pkts) * total_pps if total_pkts > 0 else 0.0
            interactive = c2s_pps > EXFIL_MAX_C2S_PPS

            print_stats(features, score, rules)

            if is_alert and (not in_cooldown) and (not interactive):
                consecutive_anomalies[fk] += 1
            else:
                consecutive_anomalies[fk] = 0

            if consecutive_anomalies[fk] >= REQUIRE_CONSECUTIVE and not in_cooldown:
                last_alert_time[fk] = now
                consecutive_anomalies[fk] = 0

                src_ip, dst_ip, src_p, dst_p = fk
                log_entry = {
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "anomaly_type": anomaly_type,
                    "severity": severity,
                    "score": score,
                    "triggered_rules": rules,
                    "flow": {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_p,
                        "dst_port": dst_p,
                        "server_endpoint": {"ip": server_ep[0], "port": server_ep[1]} if server_ep else None,
                    },
                    "features": features,
                }
                with open(ALERTS_PATH, "a", encoding="utf-8") as log:
                    log.write(json.dumps(log_entry) + "\n")

                print(f"ALERT logged for flow {fk}\n")

            flow_packets[fk].clear()
            flow_start[fk] = time.time()

    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
