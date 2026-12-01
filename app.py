"""NetTrace Lab — Streamlit 7-tab dashboard for TCP/IP inspection and ML anomaly detection."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from nettrace.anomaly import detect_anomalies, generate_synthetic_telemetry
from nettrace.network_inspector import (
    get_active_sockets,
    inspect_local_network,
    query_dns_raw,
    resolve_system_dns,
    run_stun_nat_check,
)
from nettrace.packet_analyzer import (
    build_encapsulation_layers,
    capture_packets_scapy,
    check_scapy_available,
    parse_ipv4_header,
    parse_tcp_header,
    parse_udp_header,
)
from nettrace.route_tracer import generate_sample_trace, run_traceroute
from nettrace.viz import plot_anomaly_comparison, plot_geo_route, plot_hop_latency

st.set_page_config(page_title="NetTrace Lab", page_icon="🌐", layout="wide")

st.title("NetTrace Lab — End-to-End TCP/IP & ML Anomaly Dashboard")
st.caption(
    "Hybrid mode: lightweight pure-Python by default (no Admin needed), plus an optional Scapy sniffer tab."
)

# Sidebar global settings
with st.sidebar:
    st.header("Controls")
    target_host = st.text_input("Target domain / host", value="example.com")
    mask_privacy = st.checkbox(
        "Privacy Mask (hide real IPs & MACs)",
        value=True,
        help="Replaces private IPs with 192.168.x.x, public IPs with <PUBLIC_IP>, and MACs with aa:bb:cc:dd:ee:ff.",
    )
    st.info(
        "Note on limits: Traceroute RTTs are approximate (routers may deprioritize ICMP), "
        "and IP geolocation is approximate (database city/ISP level)."
    )

tabs = st.tabs(
    [
        "1. DNS (UDP 53)",
        "2. Local LAN (L2/L3)",
        "3. Layer 4 & Encapsulation",
        "4. Hop-by-Hop Route",
        "5. NAT & STUN",
        "6. ML Anomalies",
        "7. Scapy Sniffer (Optional)",
    ]
)

# ---------------------------------------------------------------------------
# Tab 1: DNS Resolution
# ---------------------------------------------------------------------------
with tabs[0]:
    st.subheader("DNS Resolution — Raw UDP Port 53 Query vs OS Resolver")
    st.write(
        "Before your laptop sends a packet to a website, DNS translates the domain name into an IPv4 (`A`) or IPv6 (`AAAA`) address."
    )
    c1, c2 = st.columns(2)
    qtype = c1.selectbox("Record type", ["A", "AAAA"])
    nameserver = c2.text_input("DNS server (UDP port 53)", value="8.8.8.8")

    if st.button("Run DNS Query", type="primary"):
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("**Raw UDP Port 53 Packet**")
            try:
                raw_res = query_dns_raw(target_host, qtype=qtype, nameserver=nameserver)
                st.metric("DNS RTT", f"{raw_res['rtt_ms']} ms")
                st.write(
                    f"Query size: `{raw_res['query_bytes_len']} B` | Response size: `{raw_res['response_bytes_len']} B` | "
                    f"TX ID matched: `{raw_res['tx_id_matched']}`"
                )
                if raw_res["answers"]:
                    st.dataframe(pd.DataFrame(raw_res["answers"]), use_container_width=True)
                else:
                    st.warning("No matching records returned (RCODE: " + str(raw_res["rcode"]) + ").")
            except Exception as exc:
                st.error(f"Raw DNS query failed: {exc}")

        with col_b:
            st.markdown("**OS System Resolver (`socket.getaddrinfo`)**")
            sys_res = resolve_system_dns(target_host)
            st.json(sys_res)

# ---------------------------------------------------------------------------
# Tab 2: Local Network (L2/L3)
# ---------------------------------------------------------------------------
with tabs[1]:
    st.subheader("Local Network — Layer 2 (MAC/ARP) & Layer 3 (Private IP/Gateway)")
    if st.button("Inspect Local Network", type="primary"):
        net = inspect_local_network(mask_privacy=mask_privacy)
        m1, m2, m3 = st.columns(3)
        m1.metric("Private IP", net["private_ip"])
        m2.metric("Subnet Mask", net["subnet_mask"])
        m3.metric("Default Gateway", net["default_gateway"])

        st.markdown("**ARP Table (IP -> MAC mapping on your local LAN)**")
        if net["arp_entries"]:
            st.dataframe(pd.DataFrame(net["arp_entries"]), use_container_width=True)
        else:
            st.info("No ARP entries parsed.")

# ---------------------------------------------------------------------------
# Tab 3: Layer 4 Sockets & Encapsulation
# ---------------------------------------------------------------------------
with tabs[2]:
    st.subheader("Layer 4 — Active Sockets, Ephemeral Ports & Encapsulation")
    st.markdown("**Interactive TCP/IP Encapsulation (L7 -> L2)**")
    ec1, ec2, ec3 = st.columns(3)
    sample_payload = ec1.text_input("Application payload", value="GET / HTTP/1.1")
    proto_choice = ec2.selectbox("Transport protocol", ["TCP", "UDP"])
    dst_port = ec3.number_input("Destination port", min_value=1, max_value=65535, value=443)
    layers = build_encapsulation_layers(
        app_payload=sample_payload, dst_port=int(dst_port), protocol=proto_choice
    )
    st.dataframe(pd.DataFrame(layers), use_container_width=True)

    st.markdown("**Active TCP/UDP Sockets on This Machine**")
    if st.button("Refresh Active Sockets"):
        socks = get_active_sockets(limit=40, mask_privacy=mask_privacy)
        if socks:
            df_socks = pd.DataFrame(socks)
            ephemeral_count = int(df_socks["ephemeral"].sum())
            st.write(f"Showing {len(df_socks)} sockets ({ephemeral_count} using ephemeral ports 49152–65535).")
            st.dataframe(df_socks, use_container_width=True)
        else:
            st.info("No sockets returned (check that `psutil` is installed).")

# ---------------------------------------------------------------------------
# Tab 4: Hop-by-Hop Routing
# ---------------------------------------------------------------------------
with tabs[3]:
    st.subheader("Hop-by-Hop Routing — Traceroute, RTT, Jitter, Loss & Geolocation")
    rc1, rc2, rc3 = st.columns(3)
    max_hops = rc1.slider("Max hops", min_value=5, max_value=25, value=12)
    enrich_geo = rc2.checkbox("Lookup approximate Geo + ASN", value=True)
    use_sample = rc3.checkbox("Use offline sample trace (fast)", value=True)

    if st.button("Run / Load Trace", type="primary"):
        if use_sample:
            trace_rows = generate_sample_trace(mask_privacy=mask_privacy)
        else:
            with st.spinner(f"Running traceroute to {target_host} (may take 15–35s)..."):
                try:
                    trace_rows = run_traceroute(
                        target_host,
                        max_hops=max_hops,
                        enrich_geo=enrich_geo,
                        mask_privacy=mask_privacy,
                    )
                except Exception as exc:
                    st.error(f"Traceroute error: {exc}")
                    trace_rows = []
        if trace_rows:
            st.session_state["last_trace"] = trace_rows

    if "last_trace" in st.session_state and st.session_state["last_trace"]:
        df_trace = pd.DataFrame(st.session_state["last_trace"])
        st.dataframe(
            df_trace[["hop", "ip", "avg_rtt_ms", "jitter_ms", "loss_pct", "city", "country", "asn"]],
            use_container_width=True,
        )
        st.plotly_chart(plot_hop_latency(df_trace), use_container_width=True)
        st.plotly_chart(plot_geo_route(df_trace), use_container_width=True)

# ---------------------------------------------------------------------------
# Tab 5: NAT & STUN
# ---------------------------------------------------------------------------
with tabs[4]:
    st.subheader("NAT & STUN — Private LAN IP vs Public IP & External Port")
    st.write(
        "Sends a raw 20-byte RFC 5389 UDP STUN Binding Request to discover how your router's NAT translates your private IP and port."
    )
    stun_host = st.text_input("STUN server", value="stun.l.google.com")
    stun_port = st.number_input("STUN UDP port", min_value=1, max_value=65535, value=19302)

    if st.button("Run STUN NAT Check", type="primary"):
        res = run_stun_nat_check(
            stun_host=stun_host, stun_port=int(stun_port), mask_privacy=mask_privacy
        )
        if res.get("status") == "ok":
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Private LAN IP", res["local_ip"])
            k2.metric("Local UDP Port", str(res["local_port"]))
            k3.metric("Public IP (STUN)", res["public_ip"])
            k4.metric("NAT Mapped Port", str(res["mapped_port"]))
            st.success(
                f"Behind NAT: `{res['behind_nat']}` | Port Translated: `{res['port_translated']}` | "
                f"STUN RTT: `{res['rtt_ms']} ms` ({res['attribute']})"
            )
        else:
            st.error(f"STUN check failed: {res.get('error')}")

# ---------------------------------------------------------------------------
# Tab 6: ML Anomaly Detection
# ---------------------------------------------------------------------------
with tabs[5]:
    st.subheader("ML Anomaly Detection — Isolation Forest vs Robust Z-Score (MAD)")
    ac1, ac2, ac3 = st.columns(3)
    data_source = ac1.radio(
        "Telemetry source",
        ["Synthetic 40-hop dataset (offline)", "Last trace from Tab 4"],
        index=0,
    )
    contamination = ac2.slider("Isolation Forest contamination", 0.02, 0.30, 0.10, 0.02)
    z_thresh = ac3.slider("Robust Z-Score threshold", 2.0, 5.0, 3.5, 0.5)

    if data_source == "Last trace from Tab 4" and st.session_state.get("last_trace"):
        raw_df = pd.DataFrame(st.session_state["last_trace"])
    else:
        raw_df = generate_synthetic_telemetry(n_points=40, seed=42)

    scored_df = detect_anomalies(raw_df, contamination=contamination, z_threshold=z_thresh)
    c_if = int(scored_df["iforest_anomaly"].sum())
    c_rz = int(scored_df["zscore_anomaly"].sum())
    c_both = int((scored_df["iforest_anomaly"] & scored_df["zscore_anomaly"]).sum())

    s1, s2, s3 = st.columns(3)
    s1.metric("Isolation Forest Flags", c_if)
    s2.metric("Robust Z-Score Flags", c_rz)
    s3.metric("Both Agreed", c_both)

    st.plotly_chart(plot_anomaly_comparison(scored_df), use_container_width=True)
    st.dataframe(
        scored_df[["hop", "avg_rtt_ms", "jitter_ms", "loss_pct", "robust_zscore", "iforest_score", "agreement"]],
        use_container_width=True,
    )

# ---------------------------------------------------------------------------
# Tab 7: Optional Scapy Sniffer
# ---------------------------------------------------------------------------
with tabs[6]:
    st.subheader("Optional Live Packet Sniffer (Scapy + Npcap)")
    st.warning(
        "Ethical use only: Capture only your own traffic on your own network. "
        "On Windows, live capture requires Npcap and an Administrator PowerShell terminal."
    )
    scapy_info = check_scapy_available()
    st.write(f"**Scapy status:** {scapy_info['message']}")

    sc1, sc2 = st.columns(2)
    pkt_count = sc1.slider("Packets to capture", 5, 30, 10)
    bpf = sc2.text_input("BPF filter", value="ip")

    if st.button("Capture Live Packets (Optional)"):
        cap = capture_packets_scapy(
            count=pkt_count, timeout=8, bpf_filter=bpf, mask_privacy=mask_privacy
        )
        if cap["status"] == "ok" and cap["packets"]:
            st.dataframe(pd.DataFrame(cap["packets"]), use_container_width=True)
        elif cap["status"] == "ok":
            st.info("No matching packets captured within timeout.")
        else:
            st.error(cap["error"])

    with st.expander("Offline Raw Header Parser Demo (works without Npcap/Admin)"):
        # Valid minimal 20-byte IPv4 + 20-byte TCP SYN + 8-byte UDP sample bytes
        sample_ip = bytes.fromhex("4500003c1c4640004006b1e6c0a8010a8efa0101")
        sample_tcp = bytes.fromhex("d43101bb00000001000000005002ffff00000000")
        sample_udp = bytes.fromhex("d431003500280000")
        st.json(
            {
                "IPv4_Header": parse_ipv4_header(sample_ip, mask_privacy=mask_privacy),
                "TCP_Header": parse_tcp_header(sample_tcp),
                "UDP_Header": parse_udp_header(sample_udp),
            }
        )
