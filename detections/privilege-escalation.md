# Privilege Escalation: Admin Group Addition

## MITRE ATT&CK
T1078.003 Valid Accounts: Local Accounts / T1136 Create Account (Privilege Escalation, Persistence)

## Splunk SPL
```spl
index=wineventlog EventCode=4728 OR EventCode=4732 OR EventCode=4756 earliest=-24h
| table _time host actor user group_name src_ip
| rename actor AS added_by, user AS added_user
```

## False Positives
Approved access requests, IT provisioning, break-glass account use during incidents.

## Triage Steps
Match against change/access tickets; confirm with the approver; if unapproved, remove membership, review the actor account, and audit actions by the added user.
