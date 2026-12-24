# L2 Incident Escalation Note

## 1. Incident Summary

* **Alert Title:** RDP Brute-Force Followed by Successful Login & Privilege Escalation

* **Severity:** High

* **Status:** Escalated to SOC L2

* **Target Host:** `DESKTOP-3Q58P5N` (Windows Victim)

* **Compromised Account:** `soc_test`

* **SIEM Source:** Splunk Enterprise (`index=windows`)

## 2. Investigation Timeline

* *(Note: Replace the example times below with your exact Splunk timestamps if needed.)*

| Step | Event ID | Description | 
| ----- | ----- | ----- | 
| 1 | `4625` | Multiple failed RDP login attempts detected on `soc_test` from the attacker machine. | 
| 2 | `4624` (Type 10) | Successful RDP login detected for `soc_test` after the failed password attempts. | 
| 3 | `1` / `4688` | User ran `whoami /priv` to check local account permissions. | 
| 4 | `4732` | Account `soc_test` was added to the local `Administrators` group. | 

## 3. Baseline Check (Benign vs. Malicious)

* **Activity Window:** Checked against normal business hours (9:00 AM – 6:00 PM).

* **Network Scope:** Checked against the internal lab subnet (`192.168.102.0/24`).

* **Verdict:** **True Positive (Malicious).** Multiple failed logins followed by a successful remote login (`Logon Type 10`) and an admin group change is not normal user behavior.

## 4. Extracted IoCs (Indicators of Compromise)

* **Network IoCs:**

  * Target Service / Port: `RDP (TCP/3389)`

  * Attacker Source IP: `192.168.102.132 ` 

* **Host IoCs:**

  * Target Hostname: `DESKTOP-3Q58P5N`

  * Compromised User: `soc_test`

  * Commands Observed: `whoami /priv`, `net localgroup Administrators soc_test /add`

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | 
| ----- | ----- | ----- | 
| **Credential Access** | `T1110` | Brute Force | 
| **Lateral Movement / Initial Access** | `T1021.001` | Remote Services: Remote Desktop Protocol | 
| **Discovery** | `T1033` / `T1087` | System Owner / User Discovery | 
| **Privilege Escalation** | `T1098` | Account Manipulation | 

## 6. Recommended Actions for L2

1. **Isolate the host:** Disconnect `DESKTOP-3Q58P5N` from the network to stop further movement.

2. **Secure the account:** Disable `soc_test` or reset its password immediately.

3. **Remove extra access:** Remove `soc_test` from the local `Administrators` group.

4. **Block the source:** Block the attacker IP on the firewall.

5. **Check other hosts:** Search Splunk across other Windows machines for `EventCode=4625` or `4624` from the same source IP.