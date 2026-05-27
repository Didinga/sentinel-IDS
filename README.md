# 👻 Ghost-Net — Proactive Threat Detection

A terminal-based Intrusion Detection System (IDS) built in Python using Scapy. Monitors network traffic in real time, detects TCP SYN port scans, and displays a live dashboard with threat classification.

Paired with a SYN scan simulator to demonstrate the full **attacker vs. defender** workflow.

---

## Features

- Live terminal dashboard with color-coded threat levels (STABLE / WARNING / CRITICAL)
- Detects TCP SYN port scanning in real time
- Automatic incident report generation on exit
- Lightweight packet capture via Scapy (no packets stored in memory)

---

## Requirements

```bash
pip install scapy
```

> Requires Python 3.7+

---

## Usage

**1. Start the IDS (requires root):**
```bash
sudo python3 ghost_net.py
```

**2. In a second terminal, run the attack simulator (requires root):**
```bash
sudo python3 simulate_attack.py
```

Watch the dashboard detect and classify the incoming SYN scan in real time.

Press `Ctrl+C` to stop — a report will be saved automatically to `report.txt`.

---

## Project Structure

```
ghost-net/
├── ghost_net.py        # IDS — monitors traffic, renders dashboard
├── simulate_attack.py  # Red team — generates SYN packets for testing
└── report.txt          # Auto-generated incident report (created on exit)
```

---

## Known Limitations

This is a demo/educational project. Known limitations for production use:

- **Interface hardcoded to `lo` (loopback)** — real deployment would need configurable interface selection (e.g. `eth0`, `wlan0`)
- **Dashboard refresh rate fixed at 0.5s** — under extreme flood conditions some packets may still be missed at the display level (all packets are still counted correctly)
- **No persistent storage** — threat data is held in memory only; restarting clears all history except the final report

---

## Tech Stack

`Python` · `Scapy` · `Threading` · `Linux`

---

## Author

[Didinga](https://github.com/Didinga)
