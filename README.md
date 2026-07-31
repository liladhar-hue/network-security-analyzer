#  Network Security Analyzer

A modular, Python-based network security auditing tool designed to automate asset discovery, active port mapping, and signature-based vulnerability identification. Built to bridge the gap between offensive testing and defensive network monitoring.

## 🚀 Key Features

*   **Active Host Discovery**: Uses Scapy to craft layer-2 ARP broadcast requests alongside ICMP ping sweeps for fast, reliable live-host mapping within a CIDR subnet.
*   **Multi-Threaded Port Scanner**: Leverages Python's native socket architecture and `python-nmap` bindings to systematically map open TCP/UDP ports.
*   **Vulnerability Mapping**: Correlates service banners caught during scans against known service vulnerability profiles to highlight potential exploit paths.
*   **Real-time Traffic Monitor**: Tracks active sockets and captures ongoing network flows to provide a blue-team perspective on local network traffic.

---

##  Architecture & Core Modules

The application is built with a clean, modular structure to allow independent module testing and scalability:

```text
network-security-analyzer/
├── main.py                   # Central orchestration engine and CLI controller
├── device_scanner.py         # Handles Layer-2 (ARP) and Layer-3 subnet sweeps
├── port_scanner.py           # Executes TCP connection/syn scans and banner grabbing
├── vulnerability.py          # Formats service names and identifies risk profiles
├── cve_lookup.py             # Interfaces with local/remote vulnerability datasets
└── network_monitoring.py     # Live packet inspection engine built with Scapy
```

---

##  Installation & Setup

### Prerequisites
Ensure you have `nmap` installed on your base system before setting up the Python bindings:
```bash
sudo apt update && sudo apt install nmap -y
```

### Setup Environment
Clone the repository and install the dependencies inside a dedicated virtual environment:
```bash
# Clone the repository
git clone https://github.com/liladhar-hue/network-security-analyzer.git
cd network-security-analyzer

# Initialize and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install required networking libraries
pip install -r requirements.txt
```

---

## 💻 Usage

Because the tool builds raw sockets with `Scapy` and initializes low-level interface sniffing, **root privileges are required** to execute the script:

```bash
sudo ./venv/bin/python3 main.py
```

### Expected Output Example
```text
[+] Initializing Subnet Scan on 192.168.1.0/24...
--------------------------------------------------
IP Address       MAC Address         Vendor
--------------------------------------------------
192.168.1.1      00:50:56:C0:00:08   VMware, Inc.
192.168.1.105    B4:2E:99:A1:C2:E4   Target Host

[+] Scanning Ports on 192.168.1.105...
    - Port 22/tcp   [OPEN]  --> Service: OpenSSH 8.2p1
    - Port 80/tcp   [OPEN]  --> Service: Apache httpd 2.4.41
    - Port 3306/tcp [OPEN]  --> Service: MySQL 8.0.19

[!] Vulnerability Alert: Apache httpd 2.4.41 matches legacy signature patterns. 
    Cross-reference with cve_lookup module to check for available exploits.
```

---

##  Tech Stack & Dependencies

*   **Language**: Python 3
*   **Core Packet Crafting**: `Scapy` (For crafting and parsing layer-2/3 network frames)
*   **Scanner Framework**: `python-nmap` (Wrapper for raw asynchronous Nmap engine calls)
*   **Environment Management**: Python Virtualenv

---

##  Legal & Ethical Disclaimer

This software is developed strictly for **educational purposes and authorized security research**. Unauthorized scanning, sniffing, or mapping of infrastructure without explicit, written permission from the systems' legal owner is strictly illegal and punishable by law. The developer assumes zero liability for misuse or damage caused by this software package.
