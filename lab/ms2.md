# Scan Report

Date: 2026-12-08 01:24

## Summary

- Hosts: 1
- Open ports: 31
- Findings: 9 Critical, 9 High, 6 Medium, 14 Low, 0 Info

## Findings

### [Critical] Possible known vulnerabilities in vsftpd 2.3.4 — 192.168.56.101:21

NVD lists these CVEs for this version:
- CVE-2011-2523 (CVSS 9.8): vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.
- CVE-2021-3618 (CVSS 7.4): ALPACA is an application layer protocol content confusion attack, exploiting TLS servers implementing different protocols but using compatible certificates, such as multi-domain or wildcard certificat
- CVE-2015-1419 (CVSS 5.0): Unspecified vulnerability in vsftpd 3.0.2 and earlier allows remote attackers to bypass access restrictions via unknown vectors, related to deny_file parsing.

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update vsftpd to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in OpenSSH 4.7p1 — 192.168.56.101:22

NVD lists these CVEs for this version:
- CVE-2010-4478 (CVSS 9.8): OpenSSH 5.6 and earlier, when J-PAKE is enabled, does not properly validate the public parameters in the J-PAKE protocol, which allows remote attackers to bypass the need for knowledge of the shared s
- CVE-2016-1908 (CVSS 9.8): The client in OpenSSH before 7.2 mishandles failed cookie generation for untrusted X11 forwarding and relies on the local X11 server for access-control decisions, which allows remote X11 clients to tr
- CVE-2023-38408 (CVSS 9.8): The PKCS#11 feature in ssh-agent in OpenSSH before 9.3p2 has an insufficiently trustworthy search path, leading to remote code execution if an agent is forwarded to an attacker-controlled system. (Cod
- CVE-2015-5600 (CVSS 8.1): The kbdint_next_device function in auth2-chall.c in sshd in OpenSSH through 6.9 does not properly restrict the processing of keyboard-interactive devices within a single connection, which makes it eas
- CVE-2026-123158 (CVSS 8.1): sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be 
- ... and 57 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update OpenSSH to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in ISC BIND 9.4.2 — 192.168.56.101:53

NVD lists these CVEs for this version:
- CVE-2008-0122 (CVSS 10.0): Off-by-one error in the inet_network function in libbind in ISC BIND 9.4.2 and earlier, as used in libc in FreeBSD 6.2 through 7.0-PRERELEASE, allows context-dependent attackers to cause a denial of s
- CVE-2016-1286 (CVSS 8.6): named in ISC BIND 9.x before 9.9.8-P4 and 9.10.x before 9.10.3-P4 allows remote attackers to cause a denial of service (assertion failure and daemon exit) via a crafted signature record for a DNAME re
- CVE-2020-8616 (CVSS 8.6): A malicious actor who intentionally exploits this lack of effective limitation on the number of fetches performed when processing referrals can, through the use of specially crafted referrals, cause a
- CVE-2012-1667 (CVSS 8.5): ISC BIND 9.x before 9.7.6-P1, 9.8.x before 9.8.3-P1, 9.9.x before 9.9.1-P1, and 9.4-ESV and 9.6-ESV before 9.6-ESV-R7-P1 does not properly handle resource records with a zero-length RDATA section, whi
- CVE-2021-25216 (CVSS 8.1): In BIND 9.5.0 -> 9.11.29, 9.12.0 -> 9.16.13, and versions BIND 9.11.3-S1 -> 9.11.29-S1 and 9.16.8-S1 -> 9.16.13-S1 of BIND Supported Preview Edition, as well as release versions 9.17.0 -> 9.17.1 of th
- ... and 47 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update ISC BIND to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in Apache httpd 2.2.8 — 192.168.56.101:80

NVD lists these CVEs for this version:
- CVE-2010-0425 (CVSS 10.0): modules/arch/win32/mod_isapi.c in mod_isapi in the Apache HTTP Server 2.0.37 through 2.0.63, 2.2.0 through 2.2.14, and 2.3.x before 2.3.7, when running on Windows, does not ensure that request process
- CVE-2009-3555 (CVSS 9.8): The TLS protocol, and the SSL protocol 3.0 and possibly earlier, as used in Microsoft Internet Information Services (IIS) 7.0, mod_ssl in the Apache HTTP Server 2.2.14 and earlier, OpenSSL before 0.9.
- CVE-2017-3167 (CVSS 9.8): In Apache httpd 2.2.x before 2.2.33 and 2.4.x before 2.4.26, use of the ap_get_basic_auth_pw() by third-party modules outside of the authentication phase may lead to authentication requirements being 
- CVE-2017-7679 (CVSS 9.8): In Apache httpd 2.2.x before 2.2.33 and 2.4.x before 2.4.26, mod_mime can read one byte past the end of a buffer when sending a malicious Content-Type response header.
- CVE-2021-39275 (CVSS 9.8): ap_escape_quotes() may write beyond the end of a buffer when given malicious input. No included modules pass untrusted data to these functions, but third-party / external modules may. This issue affec
- ... and 86 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update Apache httpd to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in Samba 3.0.20-Debian — 192.168.56.101:139

NVD lists these CVEs for this version:
- CVE-2007-2446 (CVSS 10.0): Multiple heap-based buffer overflows in the NDR parsing in smbd in Samba 3.0.0 through 3.0.25rc3 allow remote attackers to execute arbitrary code via crafted MS-RPC requests involving (1) DFSEnum (net
- CVE-2012-1182 (CVSS 10.0): The RPC code generator in Samba 3.x before 3.4.16, 3.5.x before 3.5.14, and 3.6.x before 3.6.4 does not implement validation of an array length in a manner consistent with validation of array memory a
- CVE-2022-45141 (CVSS 9.8): Since the Windows Kerberos RC4-HMAC Elevation of Privilege Vulnerability was disclosed by Microsoft on Nov 8 2022 and per RFC8429 it is assumed that rc4-hmac is weak, Vulnerable Samba Active Directory
- CVE-2007-4572 (CVSS 9.3): Stack-based buffer overflow in nmbd in Samba 3.0.0 through 3.0.26a, when configured as a Primary or Backup Domain controller, allows remote attackers to have an unknown impact via crafted GETDC mailsl
- CVE-2007-5398 (CVSS 9.3): Stack-based buffer overflow in the reply_netbios_packet function in nmbd/nmbd_packets.c in nmbd in Samba 3.0.0 through 3.0.26a, when operating as a WINS server, allows remote attackers to execute arbi
- ... and 58 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update Samba to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in Samba 3.0.20-Debian — 192.168.56.101:445

NVD lists these CVEs for this version:
- CVE-2007-2446 (CVSS 10.0): Multiple heap-based buffer overflows in the NDR parsing in smbd in Samba 3.0.0 through 3.0.25rc3 allow remote attackers to execute arbitrary code via crafted MS-RPC requests involving (1) DFSEnum (net
- CVE-2012-1182 (CVSS 10.0): The RPC code generator in Samba 3.x before 3.4.16, 3.5.x before 3.5.14, and 3.6.x before 3.6.4 does not implement validation of an array length in a manner consistent with validation of array memory a
- CVE-2022-45141 (CVSS 9.8): Since the Windows Kerberos RC4-HMAC Elevation of Privilege Vulnerability was disclosed by Microsoft on Nov 8 2022 and per RFC8429 it is assumed that rc4-hmac is weak, Vulnerable Samba Active Directory
- CVE-2007-4572 (CVSS 9.3): Stack-based buffer overflow in nmbd in Samba 3.0.0 through 3.0.26a, when configured as a Primary or Backup Domain controller, allows remote attackers to have an unknown impact via crafted GETDC mailsl
- CVE-2007-5398 (CVSS 9.3): Stack-based buffer overflow in the reply_netbios_packet function in nmbd/nmbd_packets.c in nmbd in Samba 3.0.0 through 3.0.26a, when operating as a WINS server, allows remote attackers to execute arbi
- ... and 58 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update Samba to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Shell prompt without login — 192.168.56.101:1524

The service shows a command prompt ('root@metasploitable:/#') before any password. Anyone who connects can run commands (a backdoor or bind shell).

**Fix:** Find and stop the process on this port. Treat the host as compromised and investigate.

### [Critical] Possible known vulnerabilities in ProFTPD 1.3.1 — 192.168.56.101:2121

NVD lists these CVEs for this version:
- CVE-2019-12815 (CVSS 9.8): An arbitrary file copy vulnerability in mod_copy in ProFTPD up to 1.3.5b allows for remote code execution and information disclosure without authentication, a related issue to CVE-2015-3306.
- CVE-2011-4130 (CVSS 9.0): Use-after-free vulnerability in the Response API in ProFTPD before 1.3.3g allows remote authenticated users to execute arbitrary code via vectors involving an error that occurs after an FTP data trans
- CVE-2026-63090 (CVSS 8.8): ProFTPD before 1.3.9c and 1.3.10rc3 contains a heap-based buffer overflow vulnerability in the mod_sftp module that allows authenticated low-privilege attackers to achieve arbitrary code execution by 
- CVE-2026-42167 (CVSS 8.1): mod_sql in ProFTPD before 1.3.9a allows remote attackers to execute arbitrary code via a username, in scenarios where there is logging of USER requests with an expansion such as %U, and the SQL backen
- CVE-2026-35025 (CVSS 8.1): ProFTPD through 1.3.9b and 1.3.10rc2 contains an access control bypass vulnerability that allows authenticated FTP users to circumvent Directory ACL restrictions by prefixing paths with /proc/self/roo
- ... and 20 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update ProFTPD to the latest version, or confirm that your vendor has patched these CVEs.

### [Critical] Possible known vulnerabilities in Apache Tomcat 5.5 — 192.168.56.101:8180

NVD lists these CVEs for this version:
- CVE-2016-8735 (CVSS 9.8): Remote code execution is possible with Apache Tomcat before 6.0.48, 7.x before 7.0.73, 8.x before 8.0.39, 8.5.x before 8.5.7, and 9.x before 9.0.0.M12 if JmxRemoteLifecycleListener is used and an atta
- CVE-2025-24813 (CVSS 9.8): Path Equivalence: 'file.Name' (Internal Dot) leading to Remote Code Execution and/or Information disclosure and/or malicious content added to uploaded files via write enabled Default Servlet in Apache
- CVE-2026-55276 (CVSS 9.1): Always-Incorrect Control Flow Implementation vulnerability in Apache Tomcat meant that special roles and empty authorisation constraints were not included when the effective web.xml was logged.

This 
- CVE-2026-59083 (CVSS 9.1): Improper Handling of URL Encoding (Hex Encoding) vulnerability in Apache Tomcat's rewrite valve allowed security constraint bypass for some configurations.

This issue affects Apache Tomcat: from 11.0
- CVE-2020-8022 (CVSS 7.7): A Incorrect Default Permissions vulnerability in the packaging of tomcat on SUSE Enterprise Storage 5, SUSE Linux Enterprise Server 12-SP2-BCL, SUSE Linux Enterprise Server 12-SP2-LTSS, SUSE Linux Ent
- ... and 19 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update Apache Tomcat to the latest version, or confirm that your vendor has patched these CVEs.

### [High] FTP allows anonymous login — 192.168.56.101:21

Anyone can log in as 'anonymous' without a password. They may read or upload files.

**Fix:** Turn off anonymous login (in vsftpd: anonymous_enable=NO).

### [High] Telnet service is open — 192.168.56.101:23

Telnet sends usernames and passwords as plain text. Anyone on the network can read them.

**Fix:** Turn off Telnet. Use SSH instead.

### [High] rexec is reachable from the network — 192.168.56.101:512

The r-services send passwords as plain text and often trust other hosts without any password.

**Fix:** Close port 512 with a firewall, or allow it only from trusted admin IPs.

### [High] rlogin is reachable from the network — 192.168.56.101:513

The r-services send passwords as plain text and often trust other hosts without any password.

**Fix:** Close port 513 with a firewall, or allow it only from trusted admin IPs.

### [High] rsh is reachable from the network — 192.168.56.101:514

The r-services send passwords as plain text and often trust other hosts without any password.

**Fix:** Close port 514 with a firewall, or allow it only from trusted admin IPs.

### [High] Possible known vulnerabilities in MySQL 5.0.51a — 192.168.56.101:3306

NVD lists these CVEs for this version:
- CVE-2009-2446 (CVSS 8.5): Multiple format string vulnerabilities in the dispatch_command function in libmysqld/sql_parse.cc in mysqld in MySQL 4.0.0 through 5.0.83 allow remote authenticated users to cause a denial of service 
- CVE-2016-3440 (CVSS 7.7): Unspecified vulnerability in Oracle MySQL 5.7.11 and earlier allows remote authenticated users to affect availability via vectors related to Server: Optimizer.
- CVE-2008-0226 (CVSS 7.5): Multiple buffer overflows in yaSSL 1.7.5 and earlier, as used in MySQL and possibly other products, allow remote attackers to execute arbitrary code via (1) the ProcessOldClientHello function in hands
- CVE-2009-4484 (CVSS 7.5): Multiple stack-based buffer overflows in the CertDecoder::GetName function in src/asn.cpp in TaoCrypt in yaSSL before 1.9.9, as used in mysqld in MySQL 5.0.x before 5.0.90, MySQL 5.1.x before 5.1.43, 
- CVE-2020-1967 (CVSS 7.5): Server or client applications that call the SSL_check_chain() function during or after a TLS 1.3 handshake may crash due to a NULL pointer dereference as a result of incorrect handling of the "signatu
- ... and 200 more

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update MySQL to the latest version, or confirm that your vendor has patched these CVEs.

### [High] distccd is reachable from the network — 192.168.56.101:3632

distcc runs compile commands for anyone who can connect (CVE-2004-2687 gives a shell).

**Fix:** Close port 3632 with a firewall, or allow it only from trusted admin IPs.

### [High] Possible known vulnerabilities in UnrealIRCd 3.2.8.1 — 192.168.56.101:6667

NVD lists these CVEs for this version:
- CVE-2026-114713 (CVSS 8.6): The labeled-response module in UnrealIRCd 6.0.0 before 6.2.7.1 does not escape the IRCv3 "label" message tag when echoing it into replies, which allows any user on a network with two or more linked se
- CVE-2016-7144 (CVSS 8.1): The m_authenticate function in modules/m_sasl.c in UnrealIRCd before 3.2.10.7 and 4.x before 4.0.6 allows remote attackers to spoof certificate fingerprints and consequently log in as another user via
- CVE-2010-2075 (CVSS 7.5): UnrealIRCd 3.2.8.1, as distributed on certain mirror sites from November 2009 through June 2010, contains an externally introduced modification (Trojan Horse) in the DEBUG3_DOLOG_SYSTEM macro, which a
- CVE-2017-13649 (CVSS 5.5): UnrealIRCd 4.0.13 and earlier creates a PID file after dropping privileges to a non-root account, which might allow local users to kill arbitrary processes by leveraging access to this non-root accoun

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update UnrealIRCd to the latest version, or confirm that your vendor has patched these CVEs.

### [High] Possible known vulnerabilities in UnrealIRCd 3.2.8.1 — 192.168.56.101:6697

NVD lists these CVEs for this version:
- CVE-2026-114713 (CVSS 8.6): The labeled-response module in UnrealIRCd 6.0.0 before 6.2.7.1 does not escape the IRCv3 "label" message tag when echoing it into replies, which allows any user on a network with two or more linked se
- CVE-2016-7144 (CVSS 8.1): The m_authenticate function in modules/m_sasl.c in UnrealIRCd before 3.2.10.7 and 4.x before 4.0.6 allows remote attackers to spoof certificate fingerprints and consequently log in as another user via
- CVE-2010-2075 (CVSS 7.5): UnrealIRCd 3.2.8.1, as distributed on certain mirror sites from November 2009 through June 2010, contains an externally introduced modification (Trojan Horse) in the DEBUG3_DOLOG_SYSTEM macro, which a
- CVE-2017-13649 (CVSS 5.5): UnrealIRCd 4.0.13 and earlier creates a PID file after dropping privileges to a non-root account, which might allow local users to kill arbitrary processes by leveraging access to this non-root accoun

Version numbers can hide backported fixes. Check the vendor's notes before you report them.

**Fix:** Update UnrealIRCd to the latest version, or confirm that your vendor has patched these CVEs.

### [Medium] DNS server answers recursive queries — 192.168.56.101:53

An open resolver can be used in DNS amplification attacks and for cache poisoning.

**Fix:** Allow recursion only for your own clients (BIND: allow-recursion { trusted; };).

### [Medium] SMB is reachable from the network — 192.168.56.101:445

SMB file sharing has had serious bugs (EternalBlue) and leaks information about the host.

**Fix:** Close port 445 with a firewall, or allow it only from trusted admin IPs.

### [Medium] NFS is reachable from the network — 192.168.56.101:2049

NFS shares are often exported to everyone, so attackers can read or write files.

**Fix:** Close port 2049 with a firewall, or allow it only from trusted admin IPs.

### [Medium] MySQL is reachable from the network — 192.168.56.101:3306

A database should not be reachable from the network. Attackers try default passwords.

**Fix:** Close port 3306 with a firewall, or allow it only from trusted admin IPs.

### [Medium] PostgreSQL is reachable from the network — 192.168.56.101:5432

A database should not be reachable from the network. Attackers try default passwords.

**Fix:** Close port 5432 with a firewall, or allow it only from trusted admin IPs.

### [Medium] VNC is reachable from the network — 192.168.56.101:5900

VNC often uses weak or no passwords and sends data without encryption.

**Fix:** Close port 5900 with a firewall, or allow it only from trusted admin IPs.

### [Low] Service shows its version: vsftpd 2.3.4 — 192.168.56.101:21

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: OpenSSH 4.7p1 — 192.168.56.101:22

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: ISC BIND 9.4.2 — 192.168.56.101:53

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: Apache httpd 2.2.8 — 192.168.56.101:80

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Security headers are missing — 192.168.56.101:80

Missing: x-frame-options, content-security-policy, x-content-type-options. These headers help browsers stop clickjacking and some XSS attacks.

**Fix:** Add the missing headers in the web server or application settings.

### [Low] Service shows its version: Samba 3.0.20-Debian — 192.168.56.101:139

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: Samba 3.0.20-Debian — 192.168.56.101:445

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: ProFTPD 1.3.1 — 192.168.56.101:2121

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: MySQL 5.0.51a — 192.168.56.101:3306

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: UnrealIRCd 3.2.8.1 — 192.168.56.101:6667

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: UnrealIRCd 3.2.8.1 — 192.168.56.101:6697

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Service shows its version: Apache Tomcat 5.5 — 192.168.56.101:8180

The banner tells attackers the exact version, so they can look up known bugs quickly.

**Fix:** Hide the version in the service settings (for example ServerTokens Prod in Apache). Keep the software updated.

### [Low] Default web page is shown ('setup Tomcat successfully') — 192.168.56.101:8180

The server was installed and never set up. Forgotten servers are rarely patched.

**Fix:** Remove the default page, or turn off the web server if nobody uses it.

### [Low] Security headers are missing — 192.168.56.101:8180

Missing: x-frame-options, content-security-policy, x-content-type-options. These headers help browsers stop clickjacking and some XSS attacks.

**Fix:** Add the missing headers in the web server or application settings.

## Hosts

### 192.168.56.101

- OS guess: Linux (Ubuntu)
- Closed ports: 65369, filtered ports: 136

| Port | Service | Product | Version |
|---|---|---|---|
| 21/tcp | ftp | vsftpd | 2.3.4 |
| 22/tcp | ssh | OpenSSH | 4.7p1 |
| 23/tcp | telnet |  |  |
| 25/tcp | smtp | Postfix |  |
| 53/tcp | dns | ISC BIND | 9.4.2 |
| 80/tcp | http | Apache httpd | 2.2.8 |
| 111/tcp | rpcbind |  |  |
| 139/tcp | smb | Samba | 3.0.20-Debian |
| 445/tcp | smb | Samba | 3.0.20-Debian |
| 512/tcp | rexec |  |  |
| 513/tcp | rlogin |  |  |
| 514/tcp | rsh |  |  |
| 1099/tcp | java-rmi |  |  |
| 1524/tcp | bindshell |  |  |
| 2049/tcp | nfs |  |  |
| 2121/tcp | ftp | ProFTPD | 1.3.1 |
| 3306/tcp | mysql | MySQL | 5.0.51a |
| 3632/tcp | distccd |  |  |
| 5432/tcp | postgresql |  |  |
| 5900/tcp | vnc |  |  |
| 6000/tcp | x11 |  |  |
| 6667/tcp | irc | UnrealIRCd | 3.2.8.1 |
| 6697/tcp | irc | UnrealIRCd | 3.2.8.1 |
| 8009/tcp | ajp13 |  |  |
| 8180/tcp | http | Apache Tomcat | 5.5 |
| 8787/tcp |  |  |  |
| 43626/tcp |  |  |  |
| 47135/tcp |  |  |  |
| 47300/tcp |  |  |  |
| 50150/tcp |  |  |  |
| 53/udp | dns |  |  |
