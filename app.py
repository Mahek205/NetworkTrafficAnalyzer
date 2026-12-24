
import os
import tempfile
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st
from scapy.all import rdpcap, Ether, IP, IPv6, ARP, TCP, UDP, DNS, ICMP

# ---------------- PAGE SETTINGS ----------------

st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🌐",
    layout="wide"
)

st.title("🌐 Network Traffic Analyzer")
st.caption(
    "Analyze Ethernet frames, IP addresses, network protocols "
    "and traffic statistics from Wireshark capture files."
)

# ---------------- FILE UPLOAD ----------------

uploaded_file = st.file_uploader(
    "Upload a Wireshark capture file",
    type=["pcap", "pcapng", "cap"]
)

if uploaded_file is None:
    st.info("Upload a .pcap or .pcapng file to begin analysis.")
    st.markdown("""
    ### Features
    - Ethernet and MAC address analysis
    - IPv4 and IPv6 address analysis
    - TCP, UDP, DNS, HTTP/HTTPS and ICMP identification
    - Protocol distribution charts
    - Packet filtering and CSV export
    """)
    st.stop()

if uploaded_file.size > 50 * 1024 * 1024:
    st.error("Please upload a capture file smaller than 50 MB.")
    st.stop()

# ---------------- READ CAPTURE ----------------

temp_path = None

try:
    with tempfile.NamedTemporaryFile(
        suffix=".pcap", delete=False
    ) as temp_file:
        temp_file.write(uploaded_file.getvalue())
        temp_path = temp_file.name

    packets = rdpcap(temp_path)

except Exception as error:
    st.error(f"Could not read this capture file: {error}")
    st.stop()

finally:
    if temp_path and os.path.exists(temp_path):
        os.remove(temp_path)

if len(packets) == 0:
    st.warning("The uploaded file contains no packets.")
    st.stop()

# ---------------- ANALYZE PACKETS ----------------

records = []
layer_counts = {
    "Ethernet": 0,
    "IPv4": 0,
    "IPv6": 0,
    "ARP": 0,
    "TCP": 0,
    "UDP": 0,
    "DNS": 0,
    "ICMP": 0
}

for number, packet in enumerate(packets, start=1):
    mac_src = "-"
    mac_dst = "-"
    src_ip = "-"
    dst_ip = "-"
    src_port = "-"
    dst_port = "-"
    protocol = "Other"

    if Ether in packet:
        layer_counts["Ethernet"] += 1
        mac_src = packet[Ether].src
        mac_dst = packet[Ether].dst

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        layer_counts["IPv4"] += 1

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
        layer_counts["IPv6"] += 1

    if ARP in packet:
        layer_counts["ARP"] += 1
        protocol = "ARP"

    if TCP in packet:
        layer_counts["TCP"] += 1
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol = "TCP"

    if UDP in packet:
        layer_counts["UDP"] += 1
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol = "UDP"

    if ICMP in packet:
        layer_counts["ICMP"] += 1
        protocol = "ICMP"

    if DNS in packet:
        layer_counts["DNS"] += 1
        protocol = "DNS"

    # Basic port-based classification, not deep inspection.
    if TCP in packet and (
        packet[TCP].sport in (80, 8080)
        or packet[TCP].dport in (80, 8080)
    ):
        protocol = "HTTP"

    if TCP in packet and (
        packet[TCP].sport == 443
        or packet[TCP].dport == 443
    ):
        protocol = "TLS/HTTPS"

    records.append({
        "Packet No.": number,
        "Time": datetime.fromtimestamp(
            float(packet.time)
        ).strftime("%Y-%m-%d %H:%M:%S.%f"),
        "Source IP": src_ip,
        "Destination IP": dst_ip,
        "Source MAC": mac_src,
        "Destination MAC": mac_dst,
        "Source Port": src_port,
        "Destination Port": dst_port,
        "Protocol": protocol,
        "Length (bytes)": len(packet)
    })

df = pd.DataFrame(records)

# ---------------- DASHBOARD SUMMARY ----------------

st.success(f"Successfully analyzed {len(df)} packets.")

total_packets = len(df)
total_bytes = int(df["Length (bytes)"].sum())

ip_addresses = set(df["Source IP"]) | set(df["Destination IP"])
ip_addresses.discard("-")

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Packets", f"{total_packets:,}")
c2.metric("Total Traffic", f"{total_bytes:,} bytes")
c3.metric("Unique IP Addresses", len(ip_addresses))
c4.metric("Protocols Found", df["Protocol"].nunique())

st.divider()

# ---------------- CHARTS ----------------

left, right = st.columns(2)

protocol_counts = df["Protocol"].value_counts().reset_index()
protocol_counts.columns = ["Protocol", "Packets"]

with left:
    st.subheader("Protocol Distribution")

    fig = px.pie(
        protocol_counts,
        names="Protocol",
        values="Packets",
        hole=0.4
    )

    st.plotly_chart(fig, use_container_width=True)

with right:
    st.subheader("Packets by Protocol")

    fig2 = px.bar(
        protocol_counts,
        x="Protocol",
        y="Packets",
        color="Protocol"
    )

    st.plotly_chart(fig2, use_container_width=True)

st.subheader("Protocol Layer Counts")

layer_df = pd.DataFrame(
    list(layer_counts.items()),
    columns=["Layer", "Packets"]
)

st.bar_chart(layer_df, x="Layer", y="Packets")

# ---------------- FILTER PACKETS ----------------

st.subheader("Packet Details")

protocol_options = ["All"] + sorted(df["Protocol"].unique().tolist())

selected_protocol = st.selectbox(
    "Filter by protocol",
    protocol_options
)

search_ip = st.text_input(
    "Search source or destination IP address"
)

filtered_df = df.copy()

if selected_protocol != "All":
    filtered_df = filtered_df[
        filtered_df["Protocol"] == selected_protocol
    ]

if search_ip.strip():
    mask = (
        filtered_df["Source IP"].str.contains(
            search_ip.strip(), case=False, regex=False
        )
        | filtered_df["Destination IP"].str.contains(
            search_ip.strip(), case=False, regex=False
        )
    )
    filtered_df = filtered_df[mask]

st.caption(f"Showing {len(filtered_df)} matching packets.")

st.dataframe(
    filtered_df,
    use_container_width=True,
    hide_index=True
)

# ---------------- CSV EXPORT ----------------

csv_data = filtered_df.to_csv(index=False).encode("utf-8")

st.download_button(
    label="Download Packet Report (CSV)",
    data=csv_data,
    file_name="network_traffic_report.csv",
    mime="text/csv"
)

st.caption(
    "Analyze only packet captures you own or are authorized to inspect. "
    "Port-based HTTP/HTTPS labels are estimates; encrypted traffic "
    "content is not decrypted by this application."
)
