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
OUTPUT_CSV = "inethi_tcp_effective_rtt_span_perflow.csv"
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
        "sample_count",
        "min_rtt_ms",
        "max_rtt_ms",
        "rtt_span_ms",
        "median_rtt_ms",
        "iqr_rtt_ms",
        "stddev_rtt_ms",
        "p90_rtt_ms"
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
        "outstanding": {},       # expected_ack -> send_ts
        "retransmitted": set(),  # expected_ack values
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

                    payload_len = len(tcp.data)
                    seq = tcp.seq
                    ack = tcp.ack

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

                    # ==========================================
                    # DATA PACKET: local → Internet
                    # ==========================================
                    if payload_len > 0:
                        if not is_internet_ip(dst_ip):
                            continue

                        expected_ack = (seq + payload_len) % (2**32)

                        if expected_ack in flows[flow_key]["outstanding"]:
                            # retransmission detected (Karn)
                            flows[flow_key]["retransmitted"].add(expected_ack)
                        else:
                            flows[flow_key]["outstanding"][expected_ack] = ts

                    # ==========================================
                    # ACK PACKET: Internet → local
                    # ==========================================
                    if tcp.flags & dpkt.tcp.TH_ACK:
                        if not is_internet_ip(src_ip):
                            continue

                        outstanding = flows[reverse_key]["outstanding"]

                        if not outstanding:
                            continue

                        # Sort expected ACKs in ascending order
                        sorted_exp = sorted(outstanding.keys())

                        for exp_ack in sorted_exp:
                            # Stop once ACK no longer covers exp_ack
                            if ack < exp_ack:
                                break

                            if exp_ack not in flows[reverse_key]["retransmitted"]:
                                send_ts = outstanding[exp_ack]
                                rtt_ms = (ts - send_ts) * 1000.0
                                if rtt_ms >= 0:
                                    flows[reverse_key]["rtts"].append(rtt_ms)

                            del outstanding[exp_ack]

                except Exception:
                    continue

        # ==========================
        # AGGREGATION (PER FLOW)
        # ==========================

        for key, data in flows.items():
            rtts = np.asarray(data["rtts"])
            if rtts.size == 0:
                continue

            min_rtt = rtts.min()
            max_rtt = rtts.max()
            rtt_span = max_rtt - min_rtt

            writer.writerow([
                *key,
                rtts.size,
                round(min_rtt, 6),
                round(max_rtt, 6),
                round(rtt_span, 6),
                round(np.median(rtts), 6),
                round(np.percentile(rtts, 75) - np.percentile(rtts, 25), 6),
                round(np.std(rtts), 6),
                round(np.percentile(rtts, 90), 6)
            ])

        csv_file.flush()

        with open(PROCESSED_LOG, "a") as f:
            f.write(fname + "\n")

    except Exception as e:
        print(f"\n[CORRUPTED] {fname} — skipped ({e})")
        with open(CORRUPTED_LOG, "a") as f:
            f.write(fname + "\n")

csv_file.close()
