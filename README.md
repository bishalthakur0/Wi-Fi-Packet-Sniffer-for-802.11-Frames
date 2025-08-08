# Wi-Fi Packet Sniffer for 802.11 Frames

**Author**: Bishal Thakur
**Date**: 09-08-2025

## 1. Overview
The Wi-Fi Packet Sniffer for 802.11 Frames is a security and analysis tool that captures and analyzes raw Wi-Fi frames at the 802.11 protocol layer. By putting the Wi-Fi interface into monitor mode, it listens to all wireless traffic in range, not just traffic destined for the host machine. It extracts key details from management, control, and data frames and detects potential security threats such as deauthentication or spoofing attacks.

## 2. Goals & Objectives
### Primary Goals
* Capture raw 802.11 Wi-Fi frames in real time.
* Parse and display details from management frames (SSID, MAC addresses, supported rates, security type).
* Detect common wireless attacks such as deauthentication floods and spoofing.

### Secondary Goals (Optional)
* Log network traffic patterns for a specific Access Point (AP) over time.
* Provide visual analytics of Wi-Fi network activity.

## 3. Functional Requirements
### 1. Interface Setup
* Enable monitor mode using tools such as `airmon-ng` or `iwconfig`.
* Select the Wi-Fi interface to sniff packets from.

### 2. Packet Capture
* Use `libpcap` (C/C++) or `Scapy` (Python) to capture 802.11 frames.
* Capture frame types:
    * Beacon frames (network announcements)
    * Probe requests/responses (device-network discovery)
    * Authentication frames (connection setup)

### 3. Frame Parsing
* Extract and display:
    * SSID (network name)
    * BSSID (AP MAC address)
    * Client MAC address
    * Supported data rates
    * Encryption/security type (Open/WEP/WPA/WPA2/WPA3)

### 4. Security Analysis
* Detect deauthentication attacks (large number of deauth frames in short time).
* Detect spoofing (same SSID/BSSID from different MAC addresses).

### 5. Logging & Reporting (Optional)
* Store results in CSV or SQLite database.
* Generate timeline of AP activity.

## 4. Non-Functional Requirements
* **Platform**: Linux (Ubuntu, Kali, Fedora).
* **Performance**: Handle at least 500 packets/sec without packet loss.
* **Reliability**: Continue sniffing even if malformed frames are encountered.
* **Security**: Run with root privileges securely; prevent accidental injection of packets.
* **Extensibility**: Allow adding parsing for more 802.11 frame types in future.

## 5. Tech Stack
| Component             | Technology / Tool           |
|-----------------------|-----------------------------|
| Programming Language  | C/C++ or Python             |
| Packet Capture Library| libpcap (C/C++) / Scapy (Python) |
| Wi-Fi Tools           | airmon-ng, iwconfig         |
| OS                    | Linux (monitor mode support)|
| Data Storage (Optional)| CSV, SQLite                 |
| Visualization (Optional)| Matplotlib, Seaborn (Python)|

## 6. Testing Plan
* **Unit Tests**: Validate parsing logic with synthetic 802.11 frame data.
* **Live Tests**: Capture packets from real networks in monitor mode.
* **Attack Simulation**: Use tools like `aireplay-ng` to generate deauthentication packets and verify detection.
* **Performance Testing**: Measure packet capture rate under heavy traffic.

## 7. Deliverables
* Source code (C/C++ or Python).
* README with installation and usage instructions.
* Sample output of captured frames.
* (Optional) CSV/SQLite logs of network activity.
* (Optional) Graphical analytics dashboard.

## 8. Timeline
| Week | Task                                                              |
|------|-------------------------------------------------------------------|
| 1    | Setup environment, research 802.11 frames, enable monitor mode    |
| 2    | Implement packet capture and parsing for beacon frames            |
| 3    | Add parsing for probe/authentication frames                       |
| 4    | Implement security detection (deauth/spoofing)                    |
| 5    | (Optional) Logging, visualization                                 |
| 6    | Testing, documentation                                            |