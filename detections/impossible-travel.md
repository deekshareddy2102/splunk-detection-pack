# Impossible Travel

## MITRE ATT&CK
T1078 Valid Accounts (Initial Access / Persistence)

## Splunk SPL
```spl
index=auth action=success earliest=-24h
| sort 0 user _time
| streamstats current=f last(_time) AS prev_time, last(src_country) AS prev_country BY user
| eval hours=(_time-prev_time)/3600
| where src_country!=prev_country AND hours<4
| table _time user prev_country src_country hours src_ip
```

## False Positives
VPN exit nodes, corporate proxies, mobile carrier NAT, shared/service accounts.

## Triage Steps
Verify both locations with the user; check device and MFA results; if unrecognised, disable account, revoke tokens, and review actions taken in both sessions.
