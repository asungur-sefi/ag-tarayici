# agtarayici — network scanner for pentest recon

[![tests](https://github.com/asungur-sefi/ag-tarayici/actions/workflows/test.yml/badge.svg)](https://github.com/asungur-sefi/ag-tarayici/actions/workflows/test.yml)

*[Türkçe](README.tr.md)*

`agtarayici` ("ağ tarayıcı" means "network scanner" in Turkish) finds live hosts, open ports and services, and then tells you **what is wrong** with them: each finding has a severity, a short "why is this risky" and a "how to fix it". It is written in pure Python (standard library only), so there is nothing to install and no admin rights are needed.

I built it to learn how tools like Nmap work inside, and to practise the recon part of a penetration test.

## Goal

When a penetration tester starts work on a new network, the first hour is about these questions:

1. Which machines are on the network?
2. Which ports are open, and which service runs behind each one?
3. Which services are set up wrong (no password, anonymous login, old protocols)?
4. What was forgotten, or should never be reachable from the network?
5. Do the versions I found have known vulnerabilities?

This tool answers them with one command, as a list of findings sorted by severity, each with a fix. It needs no install and no admin rights.

## Warning

Use this tool **only on systems you own or have written permission to test.** Scanning other people's networks can be illegal. Public (non-private) IP addresses are refused unless you add `--i-have-permission`.

## Install

You need Python 3.12 or newer. There are no dependencies.

```bash
git clone https://github.com/asungur-sefi/ag-tarayici.git
cd ag-tarayici
python -m agtarayici --help
```

Run the tests:

```bash
python -m unittest discover -s tests
```

## Usage

```bash
# one host, top ~110 ports
python -m agtarayici 192.168.56.101

# a whole network: find live hosts first, then scan them
python -m agtarayici 192.168.56.0/24

# all 65535 ports, UDP checks (SNMP, DNS) and possible CVEs from NVD
python -m agtarayici 192.168.56.101 --all-ports --udp --cve

# only some ports
python -m agtarayici 192.168.56.101 -p 22,80,8000-8100

# compare with an older scan and flag ports that are new since then
python -m agtarayici 192.168.56.101 --compare old.json -o today
```

Every scan prints a table and writes two reports: `rapor.md` (for people) and `rapor.json` (for scripts and `--compare`). Use `-o` to change the name.

## Example: Metasploitable 2

[Metasploitable 2](https://sourceforge.net/projects/metasploitable/) is a Linux VM that is vulnerable on purpose. I ran it in VirtualBox on a host-only network and scanned it from Kali (WSL):

```bash
python3 -m agtarayici 192.168.56.101 --all-ports --udp --cve --timeout 12 -o lab/ms2
```

The scan took **60 seconds**. Shortened output (full report: [`lab/ms2.md`](lab/ms2.md)):

```text
HOST            PORT       STATE  SERVICE     PRODUCT       VERSION
192.168.56.101  21/tcp     open   ftp         vsftpd        2.3.4
192.168.56.101  22/tcp     open   ssh         OpenSSH       4.7p1
192.168.56.101  23/tcp     open   telnet
192.168.56.101  80/tcp     open   http        Apache httpd  2.2.8
192.168.56.101  1524/tcp   open   bindshell
192.168.56.101  2121/tcp   open   ftp         ProFTPD       1.3.1
192.168.56.101  3306/tcp   open   mysql       MySQL         5.0.51a
...             (30 TCP ports and 1 UDP port in total)

Findings: 5 Critical, 7 High, 6 Medium, 8 Low, 0 Info
[Critical] 192.168.56.101:21 Possible known vulnerabilities in vsftpd 2.3.4
[Critical] 192.168.56.101:1524 Shell prompt without login
[High] 192.168.56.101:21 FTP allows anonymous login
[High] 192.168.56.101:23 Telnet service is open
...
[High] 192.168.56.101:3632 distccd is reachable from the network
[Medium] 192.168.56.101:53 DNS server answers recursive queries
[Low] 192.168.56.101:8180 Default web page is shown ('setup Tomcat successfully')
...
```

Why `--timeout 12`? ProFTPD on port 2121 waits about 10 seconds before it says hello (it tries a reverse DNS lookup, and the lab has no DNS). With the default 3 seconds the port is found, but the version is not.

## Checks

| ID | What it looks for | Severity |
|---|---|---|
| `open-shell` | The banner is a shell prompt (`root@host:/#`, `C:\Windows\system32>`), so anyone can run commands. The check only reads the banner. (The scanner sends one HTTP request to services that say nothing first, so a silent shell is not found.) | Critical |
| `redis-noauth` | Redis answers `PING` without a password | Critical |
| `docker-api` | Docker API (2375) answers without authentication | Critical |
| `cve-possible` | NVD lists CVEs for the product and version (`--cve`) | by CVSS |
| `ftp-anon` | FTP accepts the `anonymous` user | High |
| `telnet-open` | Telnet is open (passwords in plain text) | High |
| `snmp-public` | SNMP answers to community `public` (`--udp`) | High |
| `elastic-noauth` | Elasticsearch answers without authentication | High |
| `risky-port` | rexec/rlogin/rsh, distccd → High; SMB, RDP, VNC, NFS, databases → Medium; dev ports like 8080 → Info | High / Medium / Info |
| `dns-recursion` | DNS server is an open resolver (`--udp`) | Medium |
| `http-dirlist` | Web server lists folder contents (`Index of /`) | Medium |
| `tls-cert` | TLS certificate is self-signed, expired or not trusted | Medium |
| `tls-old` | Server accepts TLS 1.0 or 1.1 (Info if this computer cannot test old TLS) | Medium / Info |
| `new-port` | Port is open now but was not in the old scan (`--compare`) | Medium |
| `http-default` | Default page of Apache, nginx, IIS or Tomcat | Low |
| `http-headers` | Security headers are missing | Low |
| `version-disclosure` | The banner shows the exact version | Low |

## How it works

**Port state.** For each port the scanner opens a normal TCP connection (like `nmap -sT`):

- the connection works → **open**
- the host answers with a reset → **closed**
- no answer before the timeout → **filtered** (a firewall drops the packets)

Many ports are tried at the same time with a thread pool (`concurrent.futures`, 100 threads by default).

**Live hosts.** For a network range, a host is live if any common port answers (open *or* closed — a reset also proves the host is there). On a local network the OS ARP table is also read, so hosts behind a firewall are found too.

**Services.** After the port scan, the scanner reads what each open service says first (its banner). If the service says nothing, it sends an HTTP request. Regular expressions turn the banner into service, product and version, for example `SSH-2.0-OpenSSH_4.7p1` → `ssh`, `OpenSSH`, `4.7p1`.

**OS guess.** Banner words come first (`Ubuntu`, `Microsoft`...). If there are none, the ping TTL is used: Linux starts at 64, Windows at 128.

**Why CVEs are only "possible".** A version number is not proof. Linux distributions often fix a bug without changing the version number (a *backport*), so OpenSSH 4.7p1 on a patched Debian can be safe. NVD matching by name can also be wrong (see Limitations). So the report says "possible" and asks you to check the vendor's notes. Results are cached for 7 days in `~/.agtarayici_cache.json`, because NVD allows only 5 requests in 30 seconds without an API key.

## Comparison with Nmap

Same target, same day, both from Kali. Nmap: `nmap -sT -p- -sV -sC -T4` ([`lab/nmap-ms2.nmap`](lab/nmap-ms2.nmap)).

| | agtarayici | Nmap `-sV -sC` |
|---|---|---|
| Time (all ports) | 60 s (with `--udp --cve`) | 189 s |
| Open TCP ports found | 30 | 30 |
| UDP | 53 (DNS) only, by design | not in this scan (`-sU` is separate) |
| Versions found | 5 (vsftpd, OpenSSH, Apache, ProFTPD, MySQL) | almost all ports (Samba, BIND, UnrealIRCd, PostgreSQL, distccd...) |
| Bind shell on 1524 | Critical finding | "Metasploitable root shell" as a service name |
| Anonymous FTP | High finding | `ftp-anon` script output |
| Severity + why + fix | yes, for every finding | no, raw script output |
| Possible CVEs | yes (`--cve`) | no (needs the `vulners` script) |
| SMB details, signing, certificates | no | yes (`smb-os-discovery`, `smb-security-mode`, `ssl-cert`) |

**Summary:** Nmap knows many more services and protocols. Its version detection uses a large database of probes and patterns; this tool only reads banners. This tool is faster here and turns the results into a prioritised list of findings with fixes, which is the part a pentest report needs. In real work I would use both: Nmap for depth, this for a quick, readable first look.

## Result: did it reach the goal?

I tested every goal against Metasploitable 2. The evidence is in [`lab/ms2.md`](lab/ms2.md) and [`lab/nmap-ms2.nmap`](lab/nmap-ms2.nmap).

| Goal | Evidence (Metasploitable 2) | Status |
|---|---|---|
| Find live hosts | a `/24` scan found 2 live hosts out of 254 addresses | ✅ |
| Find open ports | 30 TCP ports, the same number as Nmap | ✅ |
| Explain misconfigurations | 26 findings, each with "why is this risky" and "how to fix it" (bind shell, anonymous FTP, r-services...) | ✅ |
| Find forgotten services | distcc, telnet, Tomcat default page; `--compare` flags ports that are new since the last scan | ✅ |
| Known vulnerabilities | found the vsftpd 2.3.4 backdoor (CVE-2011-2523), but only as "possible": a version number is not proof | ✅ (limited) |
| Find versions | 5 versions out of 30 services; Nmap finds almost all of them | ⚠️ partly |
| Guess the OS | "Linux (Ubuntu)", correct | ✅ (a guess) |
| No install, no admin rights | standard library only; 91 tests pass on Windows and Linux | ✅ |

Where it falls short: version detection. It does not replace Nmap; I use it next to Nmap as a fast first look.

## Limitations

- **No SYN scan, no real OS fingerprint.** These need raw packets and admin rights (Npcap on Windows). I chose plain TCP connections so it runs anywhere.
- **Version detection only from banners.** Services that wait for the client to speak (SMB, PostgreSQL, VNC, RPC) get a service name from the port number, but no version.
- **UDP is limited** to SNMP (161) and DNS (53). UDP has no handshake, so only answers are reported; silence is not "closed".
- **Slow banners can be missed.** Raise `--timeout` (see the ProFTPD example).
- **CVE matching by name** can pick up CVEs of a product with the same name from another vendor, or CVEs for a feature that is not used (for example vsftpd 2.3.4 also matched CVE-2021-3618, a TLS issue). Read them as leads, not as results.
- **UDP on Windows:** on my test machine Windows dropped UDP replies coming from the VirtualBox host-only network (Windows' own `nslookup` failed too), while Kali in WSL got them. If `--udp` finds nothing on Windows, try it from Linux.
- No MongoDB no-password check (port 27017 is only flagged as a risky port), no SMBv1 and no brute-force checks. No exploits, on purpose.

## What I learned

- **A "no" is also an answer.** A closed port sends back a reset (RST). So even a machine with no open ports shows that it is there. This is how the scanner finds live hosts. Only silence (filtered) tells you nothing.
- **Windows and Linux behave differently.** On Windows, a refused connection takes about 2 seconds, because Windows tries again. With a 1 second timeout, every closed port looked "filtered". I only found this because I ran the tests on both systems.
- **Some services talk first, some wait.** FTP, SSH and MySQL say their name and version as soon as you connect. SMB and PostgreSQL wait for you to speak first, so a banner is not enough for them. Now I understand why Nmap sends special probes. ProFTPD waited 10 seconds before it said hello, because it tried a DNS lookup that never worked in my lab.
- **A version number is not a vulnerability.** Linux distributions often fix a bug and keep the old version number. NVD can also match the wrong product by name. So a CVE list is a list of leads to check, not a result.
- **UDP is hard.** There is no handshake, so no answer can mean "closed" or "lost". On my machine Windows even dropped the UDP replies from the lab, while Kali got them.
- **A test that passes is not always right.** One of my FTP tests passed by accident: a second error hid the real one. Since then I first make a test fail, and only then make it pass.
- **Permission comes first.** Scanning other people's networks can be a crime, so the tool refuses public addresses unless you say you have permission.

## License

[MIT](LICENSE)
