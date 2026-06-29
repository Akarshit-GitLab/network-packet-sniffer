# Network Packet Sniffer

A Python-based Network Packet Sniffer built using Scapy to capture and analyze live network traffic. The application displays packet details such as source and destination IP addresses, protocols, ports, timestamps, and packet statistics in real time.

## Features

- Capture live network packets
- Display source and destination IP addresses
- Detect TCP, UDP, ICMP, and other protocols
- Show source and destination ports
- Display packet capture time
- Maintain protocol-wise packet statistics
- Real-time terminal output

## Technologies Used

- Python 3
- Scapy
- Npcap (Windows)
- VS Code

## Project Structure

```
network-packet-sniffer/
│
├── sniffer.py
├── README.md
├── requirements.txt
├── .gitignore
└── images/
    └── output.png
```

## Installation

Clone the repository:

```bash
git clone https://github.com/Akarshit-GitLab/network-packet-sniffer.git
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the project:

```bash
python sniffer.py
```

## Output

Example output:

![Packet Sniffer Output](images/output.png)

## Future Improvements

- Save packets to CSV
- Save packets to PCAP files
- Packet filtering
- GUI dashboard
- Export reports
- Protocol graphs and statistics

## Author

**Akarshit Kumar**