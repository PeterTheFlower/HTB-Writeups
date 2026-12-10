# Hack The Box — Penetration Testing Writeups & Reports

A curated collection of production-grade penetration testing writeups and vulnerability reports from completed Hack The Box machines.

My HTB Profile: https://profile.hackthebox.com/profile/019d3e23-5336-7394-b160-cd8b2bdf4b83?utm_medium=copy_url

---

## 📊 Overview & Metrics

<div align="center">

| Total Machines | 🐧 Linux | 🪟 Windows | 🟢 Easy | 🟡 Medium | 🔴 Hard |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **18** | **6** | **12** | **7** | **10** | **2** |

</div>

### ⚡ Quick Navigation
- [🐧 Linux Machines](#-linux) (6)
- [🪟 Windows Machines](#-windows) (12)
- [🏷️ Categorized Attack Index](#️-categorized-attack-index)
- [🎯 Report Standards](#-report-standards)

---

## 🗂️ Machines Directory

### 🐧 Linux

<details open>
<summary><b>Click to expand / collapse Linux machines (6)</b></summary>
<br>

| Machine | Difficulty | Attack Vector Summary | Key Tech / CVEs | Report |
| :--- | :---: | :--- | :--- | :---: |
| **[Agile](machines/linux/agile)** | `Medium` 🟡 | Flask Traceback Disclosure ➔ Authenticated CSV Export LFI ➔ Werkzeug Offline PIN Regeneration & RCE ➔ MySQL Vault Credential Extraction ➔ Chrome DevTools Remote Debugging Abuse ➔ Sudoedit Argument Injection (CVE-2023-22809) | Python, Flask, Werkzeug, Chrome DevTools, Sudoedit, CVE-2023-22809 | [📄 Read](machines/linux/agile) |
| **[Trick](machines/linux/trick)** | `Easy` 🟢 | DNS Zone Transfer (AXFR) ➔ SQLi Auth Bypass ➔ VHost Fuzzing ➔ Filter-Bypass LFI ➔ Fail2Ban Sudo Action Hijacking | BIND9, Nginx, PHP-FPM, SQLMap, Fail2Ban | [📄 Read](machines/linux/trick) |
| **[Shoppy](machines/linux/shoppy)** | `Easy` 🟢 | NoSQL Injection (Auth Bypass & Blind Exfil) ➔ MD5 Cracking ➔ Targeted VHost Fuzzing ➔ Chat Credential Leak ➔ C++ Reversing ➔ Docker Group Abuse | Node.js, MongoDB, NoSQLi, Mattermost, Ghidra, Docker LPE | [📄 Read](machines/linux/shoppy) |
| **[Union](machines/linux/union)** | `Medium` 🟡 | In-band UNION SQLi (WAF Bypass) ➔ MySQL `FILE` Priv LFI ➔ Credential Reuse ➔ `X-Forwarded-For` Command Injection ➔ Sudo NOPASSWD | MySQL `LOAD_FILE()`, `iptables` RCE, `sudo ALL` | [📄 Read](machines/linux/union) |
| **[MetaTwo](machines/linux/metatwo)** | `Easy` 🟢 | BookingPress SQLi ➔ Media Metadata XXE ➔ ProFTPD Credential Leak ➔ Passpie GPG Cracking | WordPress, CVE-2022-0739, CVE-2021-29447, Passpie | [📄 Read](machines/linux/metatwo) |
| **[Postman](machines/linux/Postman)** | `Easy` 🟢 | Unauthenticated Redis `CONFIG SET` SSH Key Injection ➔ Encrypted SSH Key Cracking ➔ Credential Reuse (`su`) ➔ Webmin Authenticated RCE (CVE-2019-12840) | Redis, ssh2john, John, Webmin, CVE-2019-12840 | [📄 Read](machines/linux/Postman) |

</details>

---

### 🪟 Windows

<details open>
<summary><b>Click to expand / collapse Windows machines (12)</b></summary>
<br>

| Machine | Difficulty | Attack Vector Summary | Key Tech / CVEs | Report |
| :--- | :---: | :--- | :--- | :---: |
| **[Driver](machines/windows/driver)** | `Easy` 🟢 | Web Default Creds ➔ Forced NTLM Coercion (SCF File Drop) ➔ Hashcat NetNTLMv2 Cracking ➔ LPE via Ricoh Driver Vulnerability | Responder, WinRM, CVE-2019-19363 | [📄 Read](machines/windows/driver) |
| **[Authority](machines/windows/authority)** | `Medium` 🟡 | Guest SMB `Development` Share ➔ Ansible Vault Cracking (`ansible2john`) ➔ PWM Config Editor LDAP URI Hijack ➔ Cleartext `svc_ldap` Bind Capture ➔ BloodHound WinRM ➔ ADCS ESC1 (`CorpVPN`) + Machine Account Quota ➔ Certipy LDAPS Shell ➔ Administrator Password Reset | Active Directory, Ansible Vault, PWM, Certipy, ESC1, BloodHound, Impacket | [📄 Read](machines/windows/authority) |
| **[Puppy](machines/windows/puppy)** | `Medium` 🟡 | AD ACL Abuse (`GenericWrite`/`GenericAll`) ➔ KeePass Database Memory/File Cracking ➔ Targeted Kerberoasting ➔ DPAPI Decryption | BloodHound, bloodyAD, KeePassXC, DPAPI | [📄 Read](machines/windows/puppy) |
| **[Administrator](machines/windows/administrator)** | `Medium` 🟡 | Active Directory Chained `ForceChangePassword` ➔ FTP Cleartext Cred Leak ➔ Password Safe Cracking ➔ Targeted Kerberoasting ➔ DCSync | BloodHound, Password Safe, DCSync, Impacket | [📄 Read](machines/windows/administrator) |
| **[Blackfield](machines/windows/blackfield)** | `Hard` 🔴 | Guest SMB Session ➔ RID Brute ➔ AS-REP Roasting ➔ `ForceChangePassword` ➔ Forensic Share LSASS Dump ➔ `SeBackupPrivilege` ➔ NTDS.dit via `wbadmin` ➔ Pass-the-Hash | BloodHound, pypykatz, Impacket secretsdump, wbadmin | [📄 Read](machines/windows/blackfield/blackfield-writeup.md) |
| **[Fluffy](machines/windows/fluffy)** | `Easy` 🟢 | Guest SMB ➔ RID Brute ➔ Writable IT Share ➔ CVE-2025-24071 NTLM Coercion ➔ NetNTLMv2 Cracking ➔ `GenericAll` Group Nesting ➔ Shadow Credentials ➔ ADCS ESC16 UPN Spoofing ➔ Pass-the-Hash | BloodHound, Responder, Certipy, bloodyAD, Impacket | [📄 Read](machines/windows/fluffy) |
| **[Jeeves](machines/windows/jeeves)** | `Medium` 🟡 | IIS/Jetty Enumeration ➔ Jenkins Groovy Console RCE ➔ KeePass Database Cracking ➔ Admin NTLM Hash ➔ PsExec Pass-the-Hash ➔ Alternate Data Stream Extraction | ffuf, Jenkins, keepass2john, John, Impacket psexec | [📄 Read](machines/windows/jeeves) |
| **[Pov](machines/windows/pov)** | `Medium` 🟡 | IIS `web.config` File Read ➔ MachineKey Leak ➔ `__VIEWSTATE` Deserialization RCE (ysoserial.net) ➔ DPAPI `PSCredential` Decryption ➔ RunasCs Pivot ➔ `SeDebugPrivilege` ➔ Mimikatz ➔ `vmtoolsd.exe` Migration to SYSTEM | IIS, ASP.NET ViewState, ysoserial.net, DPAPI, RunasCs, Mimikatz, SeDebugPrivilege | [📄 Read](machines/windows/pov) |
| **[Media](machines/windows/media)** | `Medium` 🟡 | Malicious `.m3u` Playlist ➔ Windows Media Player NetNTLMv2 Coercion ➔ Responder + Hashcat ➔ SSH Foothold ➔ Predictable MD5 Upload Folder ➔ `mklink /J` Junction into Apache Webroot ➔ PHP Webshell as LOCAL SERVICE ➔ `SeTcbPrivilege` Abuse (TcbElevation) ➔ Local Admin | XAMPP, Windows Media Player, Responder, Hashcat, Junction, PHP Webshell, SeTcbPrivilege, TcbElevation | [📄 Read](machines/windows/media) |
| **[VulnCicada](machines/windows/vulncicada)** | `Medium` 🟡 | NFS `/profiles` Export ➔ Sticky-Note Credential Leak ➔ Kerberos-only Auth (NTLM Disabled) ➔ BloodHound ➔ ADCS ESC8 (Web Enrollment over HTTP) ➔ CTI DNS Record + Kerberos Relay ➔ PetitPotam Coercion (`coerce_plus`) ➔ Certipy PKINIT ➔ DCSync | NFS, Kerberos, Certipy, ESC8, Kerberos Relay, bloodyAD, PetitPotam, DCSync | [📄 Read](machines/windows/vulncicada) |
| **[Voleur](machines/windows/voleur)** | `Medium` 🟡 | Kerberos-only Auth (NTLM Disabled) ➔ SMB `IT` Share ➔ `Access_Review.xlsx` Cracking (`office2john`) ➔ Service-Account Passwords ➔ BloodHound ➔ Targeted Kerberoasting (`WriteSPN` on `svc_winrm`) ➔ WinRM ➔ Restore Deleted `todd.wolfe` + `ACCOUNTDISABLE` Removal ➔ DPAPI Offline Decryption ➔ `jeremy.combs` ➔ `id_rsa` ➔ WSL SSH (`svc_backup`) ➔ NTDS.dit + SYSTEM/SECURITY ➔ `secretsdump` ➔ Pass-the-Hash Administrator | Kerberos, BloodHound, targetedKerberoast, Hashcat, bloodyAD, DPAPI, WSL, secretsdump | [📄 Read](machines/windows/voleur) |
| **[ReDelegate](machines/windows/redelegate)** | `Medium` 🔴 | Anonymous FTP (`Shared.kdbx`) ➔ KeePass Cracking (`Fall2024!`) ➔ SQL Guest Local Login ➔ RID Brute via MSSQL ➔ Password Spray (`Fall2024!`, no lockout) ➔ `Marie.Curie` ➔ BloodHound ACLs ➔ `ForceChangePassword` ➔ `Helen.Frost` WinRM ➔ `GenericAll` over `FS01$` ➔ Constrained Delegation (S4U2Self/S4U2Proxy) ➔ Impersonate `Ryan.Cooper` ➔ DCSync ➔ Pass-the-Hash Administrator | Active Directory, KeePass, NetExec, BloodHound, bloodyAD, Constrained Delegation, secretsdump, DCSync | [📄 Read](machines/windows/redelegate) |

</details>

---

## 🏷️ Categorized Attack Index

Quickly locate writeups by specific offensive techniques and attack families:

<details>
<summary><b>Active Directory & Windows Exploitation</b></summary>

- **Active Directory ACL Abuse**: [Puppy](machines/windows/puppy), [Administrator](machines/windows/administrator), [Blackfield](machines/windows/blackfield), [Fluffy](machines/windows/fluffy) *(`GenericAll` group nesting)*, [Voleur](machines/windows/voleur) *(`WriteSPN` / `GenericWrite` / `restore_users`)*, [ReDelegate](machines/windows/redelegate) *(`Helpdesk ForceChangePassword` + `IT GenericAll` over `FS01$`)*
- **Kerberoasting (Targeted)**: [Puppy](machines/windows/puppy), [Administrator](machines/windows/administrator), [Voleur](machines/windows/voleur) *(`WriteSPN` on `svc_winrm` → manufactured SPN)*
- **AS-REP Roasting**: [Blackfield](machines/windows/blackfield) *(no pre-auth on `support`)*
- **NTLM Relay / Forced Authentication**: [Driver](machines/windows/driver), [Fluffy](machines/windows/fluffy) *(CVE-2025-24071 `.library-ms` coercion)*, [Media](machines/windows/media) *(`.m3u` Windows Media Player SMB coercion)*
- **DCSync & Domain Compromise**: [Administrator](machines/windows/administrator), [ReDelegate](machines/windows/redelegate) *(second Domain Admin impersonated via delegation → `secretsdump -just-dc`)*
- **Kerberos Constrained Delegation (S4U2Self/S4U2Proxy)**: [ReDelegate](machines/windows/redelegate) *(`GenericAll` → `TRUSTED_TO_AUTH_FOR_DELEGATION` + `msDS-AllowedToDelegateTo` → impersonate a Domain Admin)*
- **NTDS.dit Extraction (`SeBackupPrivilege`)**: [Blackfield](machines/windows/blackfield) *(wbadmin + offline secretsdump)*, [Voleur](machines/windows/voleur) *(WSL `/mnt/c` read of an AD backup: `ntds.dit` + SYSTEM/SECURITY)*
- **DPAPI Credential Extraction**: [Puppy](machines/windows/puppy), [Pov](machines/windows/pov) *(`PSCredential` `Import-Clixml` in-context)*, [Voleur](machines/windows/voleur) *(offline masterkey/credential decryption of a restored user's profile)*
- **Shadow Credentials**: [Fluffy](machines/windows/fluffy) *(`msDS-KeyCredentialLink` abuse)*
- **ADCS Abuse (ESC16)**: [Fluffy](machines/windows/fluffy) *(UPN spoofing + missing security extension)*
- **ADCS Abuse (ESC1)**: [Authority](machines/windows/authority) *(`CorpVPN` enrollee-supplied subject + `ms-DS-MachineAccountQuota` + Certipy LDAPS password reset)*
- **ADCS Abuse (ESC8 + Kerberos Relay)**: [VulnCicada](machines/windows/vulncicada) *(web enrollment over HTTP, CTI DNS record, NTLM-disabled Kerberos relay, PetitPotam coercion)*
- **DCSync via DC Machine Account**: [VulnCicada](machines/windows/vulncicada) *(PKINIT → `DC-JPQ225$` TGT/NT hash → DRSUAPI)*
- **Pass-the-Hash**: [Fluffy](machines/windows/fluffy), [Jeeves](machines/windows/jeeves) *(PsExec)*, [Voleur](machines/windows/voleur) *(Administrator NT hash from offline NTDS → WinRM)*
- **`SeDebugPrivilege` → SYSTEM (Token Theft / Migration)**: [Pov](machines/windows/pov) *(Mimikatz + Meterpreter migration into `vmtoolsd.exe`)*
- **`SeTcbPrivilege` Abuse (`TcbElevation`)**: [Media](machines/windows/media) *(LOCAL SERVICE token forgery → local Administrators)*

</details>

<details>
<summary><b>Web Application Security & Injection</b></summary>

- **Debug Console Exploitation (RCE)**: [Agile](machines/linux/agile) *(Werkzeug PIN recalculation via LFI host artifacts)*
- **NoSQL Injection**: [Shoppy](machines/linux/shoppy) *(Authentication bypass & Blind data extraction in MongoDB)*
- **SQL Injection**: [Trick](machines/linux/trick) *(Auth Bypass & SQLMap file-read)*, [Union](machines/linux/union) *(Union-based WAF bypass)*, [MetaTwo](machines/linux/metatwo) *(BookingPress plugin CVE)*
- **Local File Inclusion (LFI) & Path Traversal**: [Agile](machines/linux/agile) *(CSV export parameter `fn` traversal)*, [Trick](machines/linux/trick) *(Nested `....//` filter bypass)*, [Union](machines/linux/union) *(via MySQL `LOAD_FILE()`)*
- **XML External Entity (XXE)**: [MetaTwo](machines/linux/metatwo) *(WAV audio metadata XXE)*
- **Command Injection (RCE)**: [Union](machines/linux/union) *(HTTP `X-Forwarded-For` injection)*, [Postman](machines/linux/Postman) *(Webmin Package Updates `u` parameter, CVE-2019-12840)*
- **Jenkins Groovy Console RCE**: [Jeeves](machines/windows/jeeves) *(unauthenticated `/script` execution)*
- **ASP.NET ViewState Deserialization**: [Pov](machines/windows/pov) *(`machineKey` leak + `ysoserial.net` `TextFormattingRunProperties`)*
- **Unrestricted File Upload & Path/Directory Abuse**: [Media](machines/windows/media) *(predictable MD5 upload dir → `mklink /J` junction into webroot)*

</details>

<details>
<summary><b>Linux Privilege Escalation & Misconfigurations</b></summary>

- **Sudo & Sudoedit Vulnerabilities**: [Agile](machines/linux/agile) *(Sudoedit CVE-2023-22809 argument injection)*, [Union](machines/linux/union) *(`NOPASSWD: ALL`)*, [Trick](machines/linux/trick) *(`NOPASSWD: /etc/init.d/fail2ban restart`)*, [Shoppy](machines/linux/shoppy) *(`(deploy) /home/deploy/password-manager`)*
- **Headless Browser & Debug Port Abuse**: [Agile](machines/linux/agile) *(Chrome DevTools Protocol inspection via loopback port 41829)*
- **Virtualenv / Cron Script Hijacking**: [Agile](machines/linux/agile) *(Injecting payload into sourced `/app/venv/bin/activate` script)*
- **Docker Socket / Group Abuse**: [Shoppy](machines/linux/shoppy) *(Host filesystem root mount via Docker daemon)*
- **Binary Reverse Engineering & Sudo**: [Shoppy](machines/linux/shoppy) *(Ghidra decompilation of C++ password manager)*
- **Service / Daemon Config Hijacking**: [Trick](machines/linux/trick) *(Fail2Ban `action.d` writable directory + sudo restart)*
- **Network / DNS Misconfigurations**: [Trick](machines/linux/trick) *(DNS AXFR zone transfer on ISC BIND)*
- **Unauthenticated Redis / SSH Key Injection**: [Postman](machines/linux/Postman) *(`CONFIG SET dir` + `dbfilename` → `authorized_keys`)*

</details>

<details>
<summary><b>Credential Harvesting & Vault Cracking</b></summary>

- **Database & Application Vault Extraction**: [Agile](machines/linux/agile) *(MySQL `superpass` database & Chrome session vault dumping)*
- **MD5 Hash Cracking**: [Shoppy](machines/linux/shoppy) *(Hashcat mode 0 on MongoDB exfiltrated user hash)*
- **Chat Intelligence & Credential Leaks**: [Shoppy](machines/linux/shoppy) *(Disclosing SSH credentials in Mattermost)*
- **KeePass Master Password Recovery**: [Puppy](machines/windows/puppy), [Jeeves](machines/windows/jeeves), [ReDelegate](machines/windows/redelegate) *(anonymous FTP `Shared.kdbx` + targeted `SeasonYear!` wordlist → `Fall2024!`)*
- **Password Spraying (no lockout)**: [ReDelegate](machines/windows/redelegate) *(seasonal `Fall2024!` against RID-enumerated users via MSSQL)*
- **Password Safe Cracking**: [Administrator](machines/windows/administrator)
- **Ansible Vault Cracking**: [Authority](machines/windows/authority) *(`ansible2john` + John on weak vault password, decrypts `svc_pwm`)*
- **Service Credential Capture (outbound LDAP bind)**: [Authority](machines/windows/authority) *(PWM `ldap_uri` repointed to attacker → cleartext `svc_ldap` bind)*
- **Office Document Password Cracking**: [Voleur](machines/windows/voleur) *(`office2john` + John on `Access_Review.xlsx`)*
- **NFS Share Credential Leak**: [VulnCicada](machines/windows/vulncicada) *(world-readable `/profiles` export + sticky-note password in `marketing.png`)*
- **Alternate Data Stream (ADS) Extraction**: [Jeeves](machines/windows/jeeves) *(`dir /R` + `Get-Content -Stream`)*
- **LSASS Memory Dump Extraction**: [Blackfield](machines/windows/blackfield) *(pypykatz on `lsass.DMP`)*
- **GPG / Passpie Key Recovery**: [MetaTwo](machines/linux/metatwo)
- **SSH Private Key Cracking**: [Postman](machines/linux/Postman) *(`ssh2john` + John on `/opt/id_rsa.bak`)*
- **Credential Reuse**: [Postman](machines/linux/Postman) *(key passphrase reused as `su` password)*
- **NetNTLMv2 Hash Cracking**: [Driver](machines/windows/driver), [Media](machines/windows/media) *(`.m3u` coercion + Hashcat mode 5600)*
- **AS-REP Hash Cracking**: [Blackfield](machines/windows/blackfield) *(Hashcat mode 18200)*

</details>

---

## 🎯 Report Standards

Every writeup in this repository adheres to a strict 7-point technical standard:

1. **Metadata & Executive Summary**: Target context, attack chain overview, and business impact.
2. **Reconnaissance & Service Enumeration**: Port matrix, Nmap outputs, and architectural theory blockquotes.
3. **Initial Access**: Deep dive into the vulnerability mechanics, payload crafting, and step-by-step execution.
4. **Privilege Escalation**: Root/SYSTEM vector analysis, permission enumeration, and **comprehensive dead-end documentation**.
5. **Attack Path Flow**: Clean ASCII / Mermaid diagram visualizing the full exploitation sequence.
6. **Tools Used**: Comprehensive matrix of tooling utilized across the engagement.
7. **Lessons Learned**: Operational reflections, defensive takeaways, and methodology improvements.

---

## ⚠️ Disclaimer
All assessments, scans, and exploitation documented in this repository were conducted strictly in authorized, isolated lab environments provided by [Hack The Box](https://www.hackthebox.com/). These writeups are authored and published strictly for defensive hardening, research, and educational purposes.
