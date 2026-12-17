# Data Exfiltration: Large Outbound Transfer

## MITRE ATT&CK
T1048 Exfiltration Over Alternative Protocol / T1567 Exfiltration Over Web Service (Exfiltration)

## Splunk SPL
```spl
index=proxy earliest=-24h
| stats sum(bytes_out) AS total_out, dc(dest) AS destinations BY src_ip user
| where total_out > 500000000
| eval total_mb=round(total_out/1048576,1)
| table src_ip user total_mb destinations
```

## False Positives
Backups, cloud sync (OneDrive/Drive), software distribution, media uploads by marketing teams.

## Triage Steps
Identify destination and files/service; check DLP alerts and user role; if unauthorised, block destination, preserve logs, and start incident response.
