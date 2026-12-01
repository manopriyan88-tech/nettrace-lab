# NetTrace Lab

An end-to-end Python + Streamlit dashboard that visualizes how data travels from your laptop to a remote server across the TCP/IP stack, combined with ML anomaly detection (Isolation Forest vs Robust Z-Score).

## Architecture (7 Tabs)
1. **DNS (UDP 53):** Builds and parses raw RFC 1035 DNS packets over UDP port 53 (`A` / `AAAA`) alongside the OS resolver.
2. **Local LAN (L2/L3):** Reads your private IP, subnet mask, default gateway, and ARP table.
3. **Layer 4 & Encapsulation:** Shows active TCP/UDP sockets, ephemeral ports (49152–65535), and L7→L2 encapsulation.
4. **Hop-by-Hop Route:** Runs `tracert`/`traceroute` (or offline sample trace), computes RTT/jitter/loss, and plots approximate Geo/ASN.
5. **NAT & STUN:** Sends a raw RFC 5389 UDP STUN Binding Request to compare private LAN IP/port vs public NAT-mapped IP/port.
6. **ML Anomalies:** Runs Isolation Forest (`scikit-learn`) on hop latency/jitter/loss telemetry and compares it against a MAD-based Robust Z-Score baseline.
7. **Scapy Sniffer (Optional):** Live packet capture on your own interface (requires Npcap + Administrator PowerShell on Windows) plus an offline raw header parser.

## Quick Start (Windows PowerShell)
```powershell
cd D:\nettrace-lab
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --cache-dir D:\pip-cache -r requirements.txt
python tests\test_core.py
streamlit run app.py
```

## Running Locally (Offline Mode)
You can run the dashboard completely offline on your local machine without Admin privileges:
```powershell
streamlit run app.py
```
By default, Streamlit opens at `http://localhost:8501` using the dark theme and headless settings in [.streamlit/config.toml](.streamlit/config.toml). When offline, you can still explore:
- **Tab 3 (Layer 4 & Encapsulation)** for local sockets and L7→L2 encapsulation diagrams
- **Tab 4 (Hop-by-Hop Route)** using the built-in offline sample trace
- **Tab 6 (ML Anomalies)** using synthetic latency/jitter/loss telemetry
- **Tab 7 (Scapy Sniffer)** using the offline raw IPv4/TCP/UDP hex header parser

## Embedding the Dashboard (`?embed=true`)
To embed NetTrace Lab inside a webpage, documentation portal, or portfolio iframe without Streamlit's top toolbar and chrome, append `?embed=true` to the running app URL:
- Local URL: `http://localhost:8501/?embed=true`
- Deployed URL: `https://<your-service>.onrender.com/?embed=true`

Example HTML `<iframe>`:
```html
<iframe
  src="https://<your-service>.onrender.com/?embed=true"
  width="100%"
  height="850"
  style="border: 0;"
  title="NetTrace Lab Dashboard"
></iframe>
```

## Privacy & Limitations
- Enable **Privacy Mask** in the sidebar to mask private IPs (`192.168.x.x`), public IPs (`<PUBLIC_IP>`), and MACs (`aa:bb:cc:dd:ee:ff`) during demos.
- Traceroute RTTs are approximate (routers may rate-limit or deprioritize ICMP).
- IP geolocation is approximate (city/ISP database level, not GPS).
- Capture only your own traffic on your own network.
