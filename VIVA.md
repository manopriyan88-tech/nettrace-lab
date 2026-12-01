# NetTrace Lab — Viva Prep & 5-Minute Demo Guide

## 5-Minute Live Demo Script
1. **0:00–0:45 (Problem & Architecture):** Explain how NetTrace Lab traces a packet from L7 down to L2, across internet hops, and flags latency anomalies with ML. Point out Privacy Mask in the sidebar.
2. **0:45–1:30 (Tab 1 & Tab 2):** Run a raw UDP port 53 DNS query for `example.com` (explain `struct.pack` header + TX ID), then show Local LAN private IP, gateway, and ARP table.
3. **1:30–2:15 (Tab 3 & Tab 5):** Show L7→L2 encapsulation overhead and ephemeral ports; run STUN to prove your laptop sits behind NAT (private LAN IP vs public IP/port).
4. **2:15–3:30 (Tab 4):** Show Hop-by-Hop RTT, jitter, loss, and approximate map. Mention why RTTs and IP geolocation are approximate.
5. **3:30–4:30 (Tab 6):** Run Isolation Forest vs Robust Z-Score. Explain why Isolation Forest catches multivariate anomalies (e.g., moderate RTT + high jitter/loss) that univariate Z-score can miss.
6. **4:30–5:00 (Tab 7 & Wrap-up):** Mention Hybrid Mode (pure-Python works without Admin; Scapy + Npcap adds live capture on your own network).

## Likely Viva Questions & Crisp Answers
1. **Why build a raw UDP port 53 DNS query instead of only using `socket.getaddrinfo`?**
   `getaddrinfo` hides the wire protocol. Building the RFC 1035 binary header with `struct.pack` lets us inspect the Transaction ID, flags, DNS label encoding, and exact byte lengths.
2. **What is the difference between ARP and DNS?**
   DNS maps a human-readable domain name to an IP address (Layer 7 -> Layer 3). ARP maps a local IPv4 address on the same LAN to a hardware MAC address (Layer 3 -> Layer 2).
3. **What are ephemeral ports?**
   Short-lived client-side source ports (typically 49152–65535) assigned by the OS so multiple outgoing connections to the same server port (like 443) stay distinct.
4. **How does STUN reveal NAT without needing router admin access?**
   Our laptop sends a 20-byte UDP Binding Request to a public STUN server. The server reads the source IP and port it received after our router's NAT translated them, and echoes them back in `XOR-MAPPED-ADDRESS`.
5. **Why are traceroute RTTs and IP geolocation approximate?**
   Routers prioritize forwarding data over replying to ICMP TTL-exceeded probes, and return paths can be asymmetric. IP geolocation maps IP blocks to ISP/city registries, not exact physical locations.
6. **Why compare Isolation Forest with Robust Z-Score (MAD)?**
   Robust Z-Score uses median and MAD (resistant to outliers) on a single feature (RTT), giving a transparent statistical baseline. Isolation Forest isolates anomalies across multiple features jointly (`avg_rtt_ms`, `jitter_ms`, `loss_pct`).
