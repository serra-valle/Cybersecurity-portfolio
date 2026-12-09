# Project 1 — Network Attack Detection & Reporting

## Objective
Deploy a Cowrie SSH honeypot, simulate attacks from Kali Linux, and document findings.

## Tools Used
- Cowrie SSH Honeypot (Ubuntu)
- Nmap 7.95 (Kali)
- Wireshark / tcpdump
- iptables

## Environment
- Attacker: Kali Linux — <ATTACKER_LAB_IP>
- Target: Ubuntu Cowrie Honeypot — <HONEYPOT_LAB_IP>

## Files
- `Security_Incident_Report_Portfolio.docx` — Full incident report
- `cowrie_nmap.nmap` — Nmap scan results
- Packet-capture evidence is withheld from the public repository; share a sanitised export on request.
- Sanitised screenshots are retained only where hostnames, local paths, and unrelated desktop details are removed.

## Key Findings
- Port 22 open — SSH intercepted by Cowrie
- Nmap fingerprinted by HASSH analysis
- Brute force login succeeded with weak credentials (root/12345)
- 183 second interactive session fully logged
