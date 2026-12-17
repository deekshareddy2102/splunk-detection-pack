# Splunk Detection Pack

Six documented Splunk SPL detections for common SOC scenarios, each with
MITRE ATT&CK mapping, false-positive notes and triage steps, plus a small
Python validator that checks every detection file is complete.

Built as a learning/portfolio project by Deeksha Reddy, a Security Analyst
working in SOC operations and Android malware analysis. The detections are
written from SOC triage practice; field names (for example `src_ip`, `user`,
`action`) should be adapted to your own data model (CIM) before production use.

## Detections
| File | Scenario | MITRE ATT&CK |
|---|---|---|
| `detections/brute-force.md` | Many failed logins, then success | T1110 Brute Force |
| `detections/impossible-travel.md` | Same user, two distant locations quickly | T1078 Valid Accounts |
| `detections/c2-beaconing.md` | Regular-interval outbound connections | T1071.001 Web Protocols |
| `detections/privilege-escalation.md` | User added to admin group | T1078.003 / T1136 |
| `detections/data-exfiltration.md` | Large outbound transfer to rare destination | T1048 Exfiltration Over Alternative Protocol |
| `detections/suspicious-powershell.md` | Encoded/hidden PowerShell execution | T1059.001 PowerShell |

## Validate the pack
```bash
python3 src/validate_detections.py
python3 -m unittest discover -s tests -v
```
The validator fails if a detection is missing its SPL, MITRE mapping,
false positives or triage sections.

## Interview explanation (30 seconds)
"I wrote six Splunk detections covering credential access, persistence,
command-and-control and exfiltration. Each one documents the SPL, the MITRE
technique, likely false positives and how I would triage the alert, and I
added a validator so the pack stays consistent as it grows."
