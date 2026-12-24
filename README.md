# RDP Brute-Force Detection & Investigation Lab (Splunk SIEM)

A hands-on SOC L1 home lab where I simulated an RDP brute-force attack, unauthorized login, and privilege escalation on a Windows machine, then detected and investigated everything in Splunk using SPL queries.

---

## 1. Lab Overview

* **Goal:** Practice how a SOC L1 analyst detects, checks, and reports a real brute-force attack.
* **Environment:** Isolated home lab with 3 virtual machines.
* **SIEM Index:** `index=windows`

| Machine | Role | Tools Used |
| :--- | :--- | :--- |
| **Kali Linux** | Attacker | Hydra, xfreerdp |
| **Windows VM** | Victim | RDP, Sysmon, Windows Event Viewer, Splunk Universal Forwarder |
| **Ubuntu Server** | SIEM Server | Splunk Enterprise |

---

## 2. Lab Architecture

![Lab Architecture](screenshots/01-lab-architecture.png)

* Kali Linux sends RDP login attempts to the Windows VM on **Port 3389**.
* Windows VM sends Security logs and Sysmon logs to the Ubuntu Splunk server on **Port 9997**.
* All logs are searched inside the Splunk web UI on **Port 8000**.

---

## 3. Lab Setup & Attack Steps

### Step 1: Prepare the Windows Victim
* Created a test user account named `soc_test`.
* Enabled Remote Desktop (RDP) and added `soc_test` to the `Remote Desktop Users` group.
* Turned on logon auditing (Success and Failure) and ran Sysmon for process logs.
* Verified local Security and Sysmon logs in **Windows Event Viewer** before forwarding to Splunk.

![Windows RDP Setup](screenshots/02-rdp-setup.png)

### Step 2: Run the Brute-Force Attack (Kali Linux)
Used Hydra to try passwords from a small wordlist against `soc_test` over RDP:

```bash
hydra -l soc_test -P passwords.txt rdp://<Windows-IP> -t 1 -W 1 -V
```

Hydra successfully found the password after multiple failed attempts.

![Hydra RDP Attack](screenshots/03-hydra-attack.png)

### Step 3: Post-Login & Privilege Escalation
* Logged in via RDP using the cracked password to generate a successful remote login log (**Event ID 4624, Logon Type 10**).
* Ran `whoami /priv` to check user permissions (creates process log **Sysmon Event ID 1 / Event ID 4688**).
* Added `soc_test` to the local `Administrators` group to simulate privilege escalation (**Event ID 4732**).

---

## 4. Splunk Detection & Investigation (SPL Queries)

All queries were run on `index=windows` inside Splunk.

### A. Find Failed Logins (Event ID 4625)
Shows all failed login attempts with time, user name, and source IP.

```spl
index=windows EventCode=4625
| table _time, ComputerName, Account_Name, Source_Network_Address, Failure_Reason
```

![Failed Logons Event 4625](screenshots/04-splunk-event-4625.png)

### B. Detect Brute-Force Attempts
Counts failed logins by user and source IP. Flags any account with more than 3 failed tries.

```spl
index=windows EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count > 3
| sort - count
```

![Brute Force Query](screenshots/05-splunk-bruteforce-query.png)

### C. Confirm Successful RDP Login (Event ID 4624)
Checks if the attacker got into the account after the failed attempts. (`Logon_Type = 10` means RDP login.)

```spl
index=windows EventCode=4624 Account_Name="soc_test"
| table _time, Account_Name, Source_Network_Address, Logon_Type
```

![Successful RDP Logon Event 4624](screenshots/06-splunk-event-4624.png)

### D. Full Attack Timeline (Correlation)
Combines failed logins, successful login, admin group change, and commands into one timeline.

```spl
index=windows (EventCode=4625 OR EventCode=4624 OR EventCode=4732 OR EventCode=4688 OR EventCode=1)
| eval EventDesc=case(
    EventCode==4625, "Failed Logon",
    EventCode==4624, "Successful Logon",
    EventCode==4732, "Added to Admin Group",
    EventCode==4688 OR EventCode==1, "Process Created"
  )
| table _time, EventCode, EventDesc, Account_Name, Source_Network_Address, New_Process_Name, CommandLine
| sort _time
```

![Correlation Timeline](screenshots/07-splunk-correlation-timeline.png)

### E. Check Baseline (Business Hours & Subnet)
Checks whether the login happened during normal work hours (9 AM – 6 PM) and from a known internal subnet.

```spl
index=windows EventCode=4624 Account_Name="soc_test"
| eval hour=strftime(_time, "%H")
| eval ActivityWindow=if(hour >= 9 AND hour < 18, "Business Hours", "After-Hours (Suspicious)")
| eval SourceType=if(cidrmatch("192.168.102.0/24", Source_Network_Address), "Internal Lab Subnet", "External/Unknown IP")
| table _time, Account_Name, Source_Network_Address, SourceType, ActivityWindow, Logon_Type
```

![Baseline Validation](screenshots/08-baseline-validation.png)

---

## 5. Key Findings & MITRE ATT&CK Mapping

| Stage | Event ID | MITRE ATT&CK ID | What Happened |
| :--- | :--- | :--- | :--- |
| Brute-Force Attack | `4625` | `T1110` (Brute Force) | Multiple failed RDP password guesses on `soc_test`. |
| Unauthorized Access | `4624` (Type 10) | `T1021.001` (RDP) | Successful remote login after failed attempts. |
| Permission Check | `1` / `4688` | `T1087` / `T1033` | Ran `whoami /priv` to view privileges. |
| Privilege Escalation | `4732` | `T1098` (Account Manipulation) | User `soc_test` was added to local `Administrators` group. |

---

## 6. Recommended Actions (L2 Handoff)

1. Disconnect the Windows machine from the network.
2. Disable or reset the password for `soc_test`.
3. Remove `soc_test` from the `Administrators` group.
4. Block the attacker IP on the firewall and check other machines for similar RDP attempts.

---

## 7. Repository Files

```text
splunk-rdp-bruteforce-detection/
├── README.md
├── spl_queries.spl
├── L2_escalation_note.md
└── screenshots/
    ├── 01-lab-architecture.png
    ├── 02-rdp-setup.png
    ├── 03-hydra-attack.png
    ├── 04-splunk-event-4625.png
    ├── 05-splunk-bruteforce-query.png
    ├── 06-splunk-event-4624.png
    ├── 07-splunk-correlation-timeline.png
    └── 08-baseline-validation.png
```

---

## Author

**Kameel Jamir Shaikh**  
* [LinkedIn](https://www.linkedin.com/in/kameel-shaikh-955203385/)  
* [GitHub](https://github.com/shaikhkameel68-debug)  
* [TryHackMe](https://tryhackme.com/p/shaikhkameel68)