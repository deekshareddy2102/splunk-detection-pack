# Brute Force Followed by Success

## MITRE ATT&CK
T1110 Brute Force (Credential Access)

## Splunk SPL
```spl
index=auth action=failure earliest=-30m
| stats count AS failures, dc(src_ip) AS sources BY user
| where failures >= 10
| join user [search index=auth action=success earliest=-30m | stats latest(_time) AS success_time BY user]
| table user failures sources success_time
```

## False Positives
Password expiry, forgotten passwords, service accounts with stale credentials, vulnerability scanners.

## Triage Steps
Confirm the success source IP/geo and device; check whether the user recognises it; force password reset and revoke sessions if suspicious; hunt for the source IP across other users.
