import os
import dpkt
import socket
import csv
import ipaddress
import numpy as np
from tqdm import tqdm
from collections import defaultdict

# ==========================
# CONFIGURATION
# ==========================

PCAP_DIR = "/home/takondwa/Desktop/foucus2"
OUTPUT_CSV = "inethi_min_50to99percentile_tcp_handshake_rtt_span_perflow.csv"
PROCESSED_LOG = "processed_files.txt"
CORRUPTED_LOG = "corrupted_files.txt"

# ==========================
# UTILS
# ==========================

def inet_to_str(inet):
    try:
        return socket.inet_ntop(socket.AF_INET, inet)
    except ValueError:
        return socket.inet_ntop(socket.AF_INET6, inet)

def is_internet_ip(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        return not (
            ip_obj.is_private or
            ip_obj.is_loopback or
            ip_obj.is_link_local or
            ip_obj.is_multicast
        )
    except ValueError:
        return False

# ==========================
# LOAD RESUME STATE
# ==========================

processed = set()
if os.path.exists(PROCESSED_LOG):
    with open(PROCESSED_LOG) as f:
        processed = set(line.strip() for line in f)

corrupted = set()
if os.path.exists(CORRUPTED_LOG):
    with open(CORRUPTED_LOG) as f:
        corrupted = set(line.strip() for line in f)

# ==========================
# CSV INIT
# ==========================

csv_exists = os.path.exists(OUTPUT_CSV)
csv_file = open(OUTPUT_CSV, "a", newline="")
writer = csv.writer(csv_file)

if not csv_exists:
    writer.writerow([
        "src_ip", "dst_ip",
        "src_port", "dst_port",
        "protocol",
        "handshake_count",
        "min_rtt_ms",
        "min_50th_percentile_span_ms",
        "min_90th_percentile_span_ms",
        "min_95th_percentile_span_ms",
        "min_97th_percentile_span_ms",
        "min_98th_percentile_span_ms",
        "min_99th_percentile_span_ms"
    ])

# ==========================
# PCAP FILE LOOP
# ==========================

pcap_files = sorted([
    f for f in os.listdir(PCAP_DIR)
    if f.endswith(".pcap")
    and f not in processed
    and f not in corrupted
])

for fname in tqdm(pcap_files, desc="PCAP files", unit="file"):
    flows = defaultdict(lambda: {
        "synack_ts": None,
        "rtts": []
    })

    try:
        with open(os.path.join(PCAP_DIR, fname), "rb") as f:
            pcap = dpkt.pcap.Reader(f)

            for ts, buf in tqdm(
                pcap,
                desc=f"Packets ({fname})",
                unit="pkt",
                leave=False
            ):
                try:
                    eth = dpkt.ethernet.Ethernet(buf)
                    if not isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                        continue

                    ip = eth.data
                    if ip.p != dpkt.ip.IP_PROTO_TCP:
                        continue

                    tcp = ip.data
                    if not isinstance(tcp, dpkt.tcp.TCP):
                        continue

                    src_ip = inet_to_str(ip.src)
                    dst_ip = inet_to_str(ip.dst)
                    src_port = tcp.sport
                    dst_port = tcp.dport
                    flags = tcp.flags

                    flow_key = (
                        src_ip, dst_ip,
                        src_port, dst_port,
                        "TCP"
                    )

                    reverse_key = (
                        dst_ip, src_ip,
                        dst_port, src_port,
                        "TCP"
                    )

                    # ==========================
                    # INTERNET-ONLY FILTERING
                    # ==========================

                    if (flags & dpkt.tcp.TH_SYN) and not (flags & dpkt.tcp.TH_ACK):
                        if not is_internet_ip(dst_ip):
                            continue

                    elif (flags & dpkt.tcp.TH_SYN) and (flags & dpkt.tcp.TH_ACK):
                        if not is_internet_ip(src_ip):
                            continue

                    elif (flags & dpkt.tcp.TH_ACK):
                        if not is_internet_ip(dst_ip):
                            continue

                    # ==========================
                    # HANDSHAKE RTT (SYN+ACK → ACK)
                    # ==========================

                    if (flags & dpkt.tcp.TH_SYN) and (flags & dpkt.tcp.TH_ACK):
                        flows[reverse_key]["synack_ts"] = ts

                    elif (flags & dpkt.tcp.TH_ACK) and not (flags & dpkt.tcp.TH_SYN):
                        synack_ts = flows[flow_key]["synack_ts"]
                        if synack_ts is not None:
                            rtt_ms = (ts - synack_ts) * 1000.0
                            if rtt_ms >= 0:
                                flows[flow_key]["rtts"].append(rtt_ms)
                            flows[flow_key]["synack_ts"] = None

                except Exception:
                    continue

        # ==========================
        # AGGREGATION
        # ==========================

        for key, data in flows.items():
            rtts = np.asarray(data["rtts"])
            if rtts.size == 0:
                continue

            min_rtt = np.min(rtts)

            p50 = np.percentile(rtts, 50)
            p90 = np.percentile(rtts, 90)
            p95 = np.percentile(rtts, 95)
            p97 = np.percentile(rtts, 97)
            p98 = np.percentile(rtts, 98)
            p99 = np.percentile(rtts, 99)

            writer.writerow([
                *key,
                rtts.size,
                round(min_rtt, 6),
                round(p50 - min_rtt, 6),
                round(p90 - min_rtt, 6),
                round(p95 - min_rtt, 6),
                round(p97 - min_rtt, 6),
                round(p98 - min_rtt, 6),
                round(p99 - min_rtt, 6),
            ])

        csv_file.flush()

        with open(PROCESSED_LOG, "a") as f:
            f.write(fname + "\n")

    except Exception as e:
        print(f"\n[CORRUPTED] {fname} — skipped ({e})")
        with open(CORRUPTED_LOG, "a") as f:
            f.write(fname + "\n")

csv_file.close()
