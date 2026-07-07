# Daily Threat Intelligence Bulletin — 2026-07-07

## TL;DR — Executive Summary
The past day has seen various attacks targeting organizations worldwide. A phishing campaign impersonating big-brand job interviews is stealing Google account credentials, while a fake IT support call on Microsoft Teams is pushing EtherRAT malware. Iranian hackers are using a new C2 framework to target Israeli organizations, and a 16-year-old Linux KVM flaw allows guest VMs to escape to the host on Intel and AMD x86 systems.

## Key Developments (Facts)
* A phishing campaign impersonating big-brand job interviews is stealing Google account credentials.
* Fake IT support calls on Microsoft Teams are pushing EtherRAT malware.
* Iranian hackers are using a new C2 framework to target Israeli organizations.
* A 16-year-old Linux KVM flaw allows guest VMs to escape to the host on Intel and AMD x86 systems.

## Analyst Assessment (Judgement)
We assess with moderate confidence that these attacks demonstrate a growing trend of sophisticated phishing campaigns targeting high-profile accounts. The use of fake IT support calls as a vector for malware delivery is also concerning, as it can trick employees into installing malicious software. We recommend that organizations prioritize employee education and awareness programs to prevent these types of attacks.

We assess with low confidence that the Iranian hackers' use of a new C2 framework is likely an attempt to expand their reach beyond Israel. However, we cannot rule out the possibility that this could be a precursor to more widespread attacks.

## Technical Details for Defenders
### [1] Spain arrests suspected member of pro-Russian hacktivist groups
* Affected products/versions: N/A
* Exploitation status: N/A
* MITRE ATT&CK techniques: T1566 (Phishing)
* Detection/m mitigation guidance: Monitor for suspicious activity related to CARR and Z-Pentest.

### [2] DEBULL Tooling Abuses Microsoft Device-Code Flow to Target M365 Accounts
* Affected products/versions: Microsoft 365
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1566 (Phishing)
* Detection/m mitigation guidance: Implement device code flow security measures, such as multi-factor authentication.

### [3] Public GitHub Issue Could Trick GitHub Agentic Workflows Into Leaking Private Repo Data
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1078 (Valid Accounts)
* Detection/m mitigation guidance: Monitor for suspicious activity related to public GitHub issues, and ensure that GitHub Agentic Workflows are configured to only access authorized repositories.

### [4] The GitHub Actions Attack Pattern Your CI Security Scanners Miss
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1195 (Supply Chain Compromise)
* Detection/m mitigation guidance: Implement regular security scans of CI/CD pipelines, and ensure that dependencies are up-to-date.

### [5] Microsoft testing new Cloud Rebuild Windows 11 recovery feature
* Affected products/versions: N/A
* Exploitation status: N/A
* MITRE ATT&CK techniques: N/A
* Detection/m mitigation guidance: Monitor for updates to the Cloud Rebuild feature, and ensure that backups are up-to-date.

### [6] CERT/CC Warns of Hidden Admin Backdoor in Tenda Router Firmware
* Affected products/versions: Tenda router firmware
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1505 (Server Software Component)
* Detection/m mitigation guidance: Ensure that Tenda router firmware is up-to-date, and monitor for suspicious activity related to the hidden admin backdoor.

### [7] BeyondTrust Patches Critical Auth Bypass Flaws in Remote Support and PRA
* Affected products/versions: BeyondTrust Remote Support and PRA
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1505 (Server Software Component)
* Detection/m mitigation guidance: Ensure that BeyondTrust Remote Support and PRA are up-to-date, and monitor for suspicious activity related to the critical auth bypass flaws.

### [8] Phishing poses as big-brand job interview to steal Google accounts
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1566 (Phishing)
* Detection/m mitigation guidance: Monitor for suspicious activity related to phishing campaigns impersonating big-brand job interviews, and ensure that employee accounts are protected with strong passwords and multi-factor authentication.

### [9] Fake IT support calls on Microsoft Teams push EtherRAT malware
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1566 (Phishing)
* Detection/m mitigation guidance: Monitor for suspicious activity related to fake IT support calls on Microsoft Teams, and ensure that employee accounts are protected with strong passwords and multi-factor authentication.

### [10] Iran-Linked Hackers Use New Cavern C2 Framework to Target Israeli Organizations
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1003 (Data Exfiltration)
* Detection/m mitigation guidance: Monitor for suspicious activity related to the Cavern C2 framework, and ensure that network traffic is monitored for signs of data exfiltration.

### [11] Vietnam arrests suspects behind HiAnime anime piracy service
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1021 (Data Destruction)
* Detection/m mitigation guidance: Monitor for suspicious activity related to data destruction, and ensure that backups are up-to-date.

### [12] 16-Year-Old Linux KVM Flaw Lets Guest VMs Escape to Host on Intel and AMD x86 Systems
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1003 (Data Exfiltration)
* Detection/m mitigation guidance: Monitor for suspicious activity related to the Linux KVM flaw, and ensure that virtual machines are configured with secure settings.

### [13] Threat Actors Probe Gitea Docker Flaw CVE-2026-20896 13 Days After Disclosure
* Affected products/versions: N/A
* Exploitation status: Confirmed
* MITRE ATT&CK techniques: T1003 (Data Exfiltration)
* Detection/m mitigation guidance: Monitor for suspicious activity related to the Gitea Docker flaw, and ensure that Docker images are up-to-date.

## Appendix — IOCs to Block

> Extracted automatically from source articles (defanged). Validate before blocking in production.

**CVE identifiers**

```
CVE-2024-42009
CVE-2026-11405
CVE-2026-40138
CVE-2026-53359
CVE-2026-20896
```


---
_Generated by cti-bulletin-generator from 21 articles (last 24h). LLM narrative reviewed sections are analyst-assist output; verify before external distribution._
