# C2 Beaconing (Regular Intervals)

## MITRE ATT&CK
T1071.001 Application Layer Protocol: Web Protocols (Command and Control)

## Splunk SPL
```spl
index=proxy earliest=-24h
| sort 0 src_ip dest _time
| streamstats current=f last(_time) AS prev_time BY src_ip dest
| eval gap=_time-prev_time
| stats count AS connections, avg(gap) AS avg_gap, stdev(gap) AS gap_stdev BY src_ip dest
| where connections>=20 AND gap_stdev<60
| table src_ip dest connections avg_gap gap_stdev
```

## False Positives
Software update checks, NTP/telemetry agents, monitoring heartbeats, CDN polling.

## Triage Steps
Check destination reputation/domain age; identify the process on the host; isolate host if unknown; hunt for the same destination across the estate.
