# Suspicious PowerShell Execution

## MITRE ATT&CK
T1059.001 Command and Scripting Interpreter: PowerShell (Execution)

## Splunk SPL
```spl
index=wineventlog EventCode=4688 earliest=-24h
| search process_name="powershell.exe"
| where like(command_line,"% -enc %") OR like(command_line,"%EncodedCommand%")
     OR like(command_line,"% -w hidden%") OR like(command_line,"%DownloadString%")
     OR like(command_line,"%Invoke-Expression%") OR like(command_line,"%iex%")
| table _time host user parent_process command_line
```

## False Positives
Admin automation, SCCM/software deployment, monitoring agents using encoded commands.

## Triage Steps
Decode the Base64 payload; check parent process and signer; look for network connections from the host; isolate and collect the script if malicious.
