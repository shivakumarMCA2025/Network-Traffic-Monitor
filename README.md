# Network Traffic Monitoring and Performance Analyzer

A beginner-friendly Python minor project that monitors the current computer's network traffic and estimates network performance.

## Features
- Live download and upload speed (Mbps)
- Total bytes received and sent
- Packet counters and interface error counters
- Latency using periodic ping tests
- Packet-loss estimate based on ping success/failure
- Live 60-sample bandwidth graph
- Wi-Fi/Ethernet interface selection
- Export collected samples to CSV

## Requirements
- Windows 10/11 (works on other platforms with `ping` available)
- Python 3.10 or newer
- Internet or LAN connection

## Setup on Windows (PowerShell)
1. Install Python from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Extract this project ZIP.
3. Open PowerShell in the extracted project folder.
4. Create a virtual environment:
   ```powershell
   python -m venv .venv
   ```
5. Activate it:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
   If PowerShell blocks activation, use:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe monitor.py
   ```
6. Install dependency:
   ```powershell
   python -m pip install -r requirements.txt
   ```
7. Run:
   ```powershell
   python monitor.py
   ```

## How to use
1. Choose **All interfaces** or a particular Wi-Fi/Ethernet interface.
2. Keep the application open while using the internet.
3. Download speed and upload speed update about once per second.
4. Latency and packet loss update through ping tests approximately every three seconds.
5. Press **Stop** to pause the readings and **Start** to resume.
6. Click **Export CSV** to save the collected data for your report.

## Important interpretation
- Mbps means megabits per second. Internet plans are often advertised in Mbps.
- The traffic counters are read from the operating system and cover the selected interface(s).
- Ping latency is measured to `8.8.8.8`. Some networks block ping; in that case latency may show "No response" even when browsing works.
- Packet loss in this app is the percentage of failed ping probes, not a complete measurement of all network packet loss.
- The app monitors your own computer's traffic statistics. It does not inspect other people's traffic or packet contents.

## Suggested project report sections
1. Abstract
2. Introduction
3. Problem statement
4. Objectives
5. Existing system and proposed system
6. Hardware/software requirements
7. System architecture and flowchart
8. Modules
9. Implementation
10. Screenshots and test cases
11. Results and discussion
12. Limitations and future enhancements
13. Conclusion
14. References

## Possible future enhancements
- Store data in SQLite
- Add selectable ping target
- Add alerts when speed/latency crosses a threshold
- Add packet capture for an authorized lab network using Scapy/Npcap
- Add a web dashboard
