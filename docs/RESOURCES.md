# Security resource catalog

OmniBugHunter ships a curated catalog of the 79 security "awesome lists" linked from
[Hack-with-Github/Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) (MIT),
each mapped to the OmniBugHunter check areas it supports. Browse it from the CLI:

```
ombh resources                      list every resource
ombh resources --guide              show how each area maps to OmniBugHunter checks
ombh resources --area auth          filter by check area (web, api, auth, payloads, ...)
ombh resources --category "Web & AppSec"
ombh resources --search "payloads"  keyword search
ombh resources --json               machine-readable catalog
```

The data lives in `ombh/resources.py`; nothing is fetched at runtime.

## Area map

| Area | What it feeds in OmniBugHunter |
| --- | --- |
| `web` | Web checks: sqli, xss, ssti, cmdi, path_traversal, nosqli, ldap, hpp, open_redirect, crlf_injection, host_header |
| `api` | API checks: api, graphql, openapi, csrf, http_methods |
| `auth` | Authentication checks: auth, authz, idor, jwt, type_juggling, viewstate, deserialization |
| `injection` | Payload library (`ombh payloads`): sqli, xss, ssti.<lang>, cmdi, path_traversal, ldap, nosql, crlf, open_redirect, ssrf, jwt, cors, xslt |
| `payloads` | Payload library (`ombh payloads`) and payload-driven probes |
| `headers` | Passive checks: headers, cookies, cors, exposed_files, backup_files, framework_debug, source_disclosure |
| `business` | Business logic checks: business_logic (price, quantity, coupon, refund tampering), race |
| `wordlists` | Candidate paths, parameters and fuzzing for discovery, backup_files and source_disclosure |
| `discovery` | Crawling, asset discovery and endpoint mapping (`ombh/scanner/discovery.py`) |
| `labs` | Local vulnerable fixtures: OmniLab (`ombh lab`) and `evals/golden.json` |
| `ai` | AI triage (`ombh triage`), prompt playbooks and prompt-injection awareness |
| `cloud` | CI/CD and cloud attack surface review |
| `network` | Network, telecom, RF and VoIP protocols |
| `hardware` | Embedded, IoT, ICS, vehicle and drone security |
| `forensics` | Malware analysis, forensics, incident response and honeypots |
| `threat_intel` | Threat intelligence, IOCs, detection engineering, YARA and Suricata rules |
| `osint` | Open-source intelligence and scoping/asset discovery |
| `red_team` | Red team tooling, command-line craft, social engineering and physical security |
| `crypto` | Cryptography references and password cracking |
| `reverse` | Reverse engineering, fuzzing and binary/kernel exploitation |
| `exploit` | Known CVE proofs-of-concept for validating findings |
| `static` | Static analysis and code review tooling |
| `learning` | Guides, training labs, talks and reference material |
| `mobile` | Android, iOS and macOS security |

## Web & AppSec

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| AppSec | https://github.com/paragonie/awesome-appsec | Resources for learning about application security | learning, web |
| Node.js Security | https://github.com/lirantal/awesome-nodejs-security | Tools, security incidents and resources around Node.js security | web, api, static |
| PHP Security | https://github.com/ziadoz/awesome-php#security | PHP libraries for secure random numbers, encryption and vulnerability scanning | web, injection, auth |
| Web Hacking | https://github.com/infoslack/awesome-web-hacking | List of web application security resources | web, api, auth, business |
| Web3 Security | https://github.com/Anugrahsr/Awesome-web3-Security | Web3 security materials and resources for pentesters and bug hunters | web, crypto |
| API Security Checklist | https://github.com/shieldfy/API-Security-Checklist | Checklist of the most important countermeasures when designing, testing and releasing an API | api, auth |
| Security Cheatsheets | https://github.com/OWASP/CheatSheetSeries | OWASP Cheat Sheet Series for application security | web, api, auth, headers |
| Web Security | https://github.com/qazbnm456/awesome-web-security | Curated list of web security materials and resources | web, api, auth |

## Payloads & Wordlists

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Payloads | https://github.com/foospidy/payloads | Collection of web attack payloads | injection, payloads |
| PayloadsAllTheThings | https://github.com/swisskyrepo/PayloadsAllTheThings | Useful payloads and bypasses for web application security and pentest/CTF | injection, payloads, auth, web |
| SecLists | https://github.com/danielmiessler/SecLists | Collection of multiple types of lists used during security assessments | wordlists, discovery |
| Probable Wordlists | https://github.com/berzerk0/Probable-Wordlists | Wordlists sorted by probability for password generation and testing | wordlists, crypto |

## Bug Bounty

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Bug Bounty | https://github.com/djadmin/awesome-bug-bounty | List of bug bounty programs and write-ups from bug bounty hunters | learning, web |
| Bug Bounty Reference | https://github.com/ngalongc/bug-bounty-reference | Bug bounty write-ups categorized by bug nature | learning, web, business |

## Vulnerable Labs

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Capsulecorp Pentest | https://github.com/r3dy/capsulecorp-pentest | Vagrant+Ansible virtual network penetration testing lab | labs |
| Detection Lab | https://github.com/clong/DetectionLab | Vagrant and Packer scripts to build a lab environment with security tooling and logging | labs, threat_intel |
| Vulhub | https://github.com/vulhub/vulhub | Pre-built vulnerable environments based on Docker Compose | labs |

## Recon & Discovery

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Asset Discovery | https://github.com/redhuntlabs/Awesome-Asset-Discovery | Resources that help during the asset discovery phase of a security assessment | osint, discovery |
| OSINT | https://github.com/jivoi/awesome-osint | Open Source Intelligence (OSINT) tools and resources | osint, discovery |

## Red Team & Pentest

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Pentest | https://github.com/enaqx/awesome-pentest | Penetration testing resources, tools and other shiny things | red_team, web |
| Red Teaming Toolkit | https://github.com/infosecn1nja/Red-Teaming-Toolkit | Open-source security tools for red teamers and threat hunters | red_team |
| Social Engineering | https://github.com/giuliacassara/awesome-social-engineering | List of awesome social engineering resources | red_team |
| Red Team Physical Tools | https://github.com/DavidProbinsky/RedTeam-Physical-Tools | Tools for physical security, red teaming and tactical covert entry | red_team |
| Shell | https://github.com/alebcay/awesome-shell | Command-line frameworks, toolkits, guides and gizmos | red_team |

## Detection

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Detection Engineering | https://github.com/infosecB/awesome-detection-engineering | Resources for designing, building and operating detective cybersecurity controls | threat_intel |
| Threat Intelligence | https://github.com/hslatman/awesome-threat-intelligence | List of awesome threat intelligence resources | threat_intel |
| ThreatHunter-Playbook | https://github.com/OTRF/ThreatHunter-Playbook | A threat hunter's playbook for hunting campaigns | threat_intel |
| Honeypots | https://github.com/paralax/awesome-honeypots | List of honeypot resources | threat_intel, forensics |
| APT Notes | https://github.com/kbandla/APTnotes | Public documents, whitepapers and articles about APT campaigns | threat_intel |
| IOC | https://github.com/sroberts/awesome-iocs | Collection of sources of indicators of compromise | threat_intel |
| YARA | https://github.com/InQuest/awesome-yara | List of awesome YARA rules, tools and people | threat_intel, forensics |
| Suricata | https://github.com/satta/awesome-suricata | Suricata IDS/IPS and network security monitoring resources | threat_intel, network |

## Malware & Forensics

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Incident Response | https://github.com/meirwah/awesome-incident-response | List of tools for incident response | forensics |
| Malware Analysis | https://github.com/rshipp/awesome-malware-analysis | List of awesome malware analysis tools and resources | forensics |
| Malware Persistence | https://github.com/Karneades/awesome-malware-persistence | Techniques adversaries use to maintain system access across restarts | forensics, threat_intel |
| Forensics | https://github.com/Cugu/awesome-forensics | List of awesome forensic analysis tools and resources | forensics |

## Reverse Engineering

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Fuzzing | https://github.com/secfigo/Awesome-Fuzzing | Fuzzing resources for learning fuzzing and early phases of exploit development | reverse |
| Reversing | https://github.com/HACKE-RC/awesome-reversing | Resources to learn reverse engineering from the start | reverse |
| Executable Packing | https://github.com/packing-box/awesome-executable-packing | Resources about executable packing and unpacking | reverse, forensics |
| Linux Kernel Exploitation | https://github.com/xairy/linux-kernel-exploitation | Links related to Linux kernel fuzzing and exploitation | reverse |
| Reverse Engineering | https://github.com/onethawt/reverseengineering-reading-list | Reverse engineering articles, books and papers | reverse |

## Cloud & CI/CD

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| CI/CD Attacks | https://github.com/TupleType/awesome-cicd-attacks | Offensive research of CI/CD systems and deployment processes | cloud |
| DevSecOps | https://github.com/devsecops/awesome-devsecops | List of awesome DevSecOps tools built with community contributions | cloud, static |
| Static Analysis | https://github.com/analysis-tools-dev/static-analysis | Static analysis tools, linters and code quality checkers for many languages | static, cloud |

## AI Security

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Prompt Injection | https://github.com/Joe-B-Security/awesome-prompt-injection | Prompt injection vulnerabilities targeting AI and LLM systems | ai |
| AI Security | https://github.com/DeepSpaceHarbor/Awesome-AI-Security | Curated list of AI security resources | ai |
| Machine Learning for Cyber Security | https://github.com/jivoi/awesome-ml-for-cybersecurity | Tools and resources related to the use of machine learning for cyber security | ai |
| Reinforcement Learning for Cyber Security | https://github.com/Kim-Hammar/awesome-rl-for-cybersecurity | Reinforcement learning resources for security | ai |

## Network & RF

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Cellular Hacking | https://github.com/W00t3k/Awesome-Cellular-Hacking | Hacking research in the 3G/4G/5G cellular security space | network |
| Mainframe Hacking | https://github.com/samanL33T/Awesome-Mainframe-Hacking | Mainframe hacking and pentesting resources | network |
| Pcaptools | https://github.com/caesar0301/awesome-pcaptools | Tools to process network traces | network |
| Real-time Communications hacking & pentesting resources | https://github.com/EnableSecurity/awesome-rtc-hacking | VoIP, WebRTC and VoLTE security topics | network |
| Tor | https://github.com/polycarbohydrate/awesome-tor | Resources about the Tor network and anonymous communication | network, osint |
| RFSec-ToolKit | https://github.com/cn0xroot/RFSec-ToolKit | Radio Frequency communication protocol hack tools | network, hardware |

## Hardware & IoT

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Drone Hacking | https://github.com/nicholasaleks/Awesome-Drone-Hacking | List of drone hacking tools and resources | hardware, network |
| Embedded and IoT Security | https://github.com/fkie-cad/awesome-embedded-and-iot-security | Curated resources about embedded and IoT security | hardware |
| Industrial Control System Security | https://github.com/hslatman/awesome-industrial-control-system-security | Resources related to Industrial Control System (ICS) security | hardware, network |
| IoT and Hardware Security | https://github.com/kayranfatih/awesome-iot-and-hardware-security | Tools, books, resources and software about IoT and hardware security | hardware |
| Vehicle Security | https://github.com/jaredthecoder/awesome-vehicle-security | Resources for learning about vehicle security and car hacking | hardware |

## Crypto & Passwords

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Cryptography | https://github.com/sobolevn/awesome-cryptography | Cryptography resources and tools | crypto |
| Password Cracking | https://github.com/n0kovo/awesome-password-cracking | Tools and resources for recovering passwords | crypto, auth |

## Mobile

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Android Security | https://github.com/ashishb/android-security-awesome | Collection of Android security related resources | mobile |
| OSX and iOS Security | https://github.com/ashishb/osx-and-ios-security-awesome | OSX and iOS related security tools | mobile |

## Exploit & Vuln Data

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| CVE PoC | https://github.com/trickest/cve | CVE Proof of Concepts (PoCs) updated daily by Trickest | exploit, web |

## Learning

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| CTF | https://github.com/apsdehal/awesome-ctf | List of CTF frameworks, libraries, resources and software | learning |
| Cyber Security University | https://github.com/brootware/awesome-cyber-security-university | Free educational resources that focus on learning cybersecurity by doing | learning, labs |
| Cyber Skills | https://github.com/joe-shenouda/awesome-cyber-skills | Curated list of hacking environments where you can train your cyber skills legally and safely | learning, labs |
| Hacking | https://github.com/carpedm20/awesome-hacking | List of awesome hacking tutorials, tools and resources | learning |
| InfoSec | https://github.com/onlurking/awesome-infosec | List of awesome infosec courses and training resources | learning |
| Sec Talks | https://github.com/PaulSec/awesome-sec-talks | List of awesome security talks | learning |
| The Art of Hacking Series | https://github.com/The-Art-of-Hacking/h4cker | Thousands of cybersecurity-related references and resources | learning |
| Free Programming Books | https://github.com/EbookFoundation/free-programming-books | Free programming books for developers | learning |
| Hacker101 | https://github.com/Hacker0x01/hacker101 | A free class for web security by HackerOne | learning, labs, web |
| Infosec Getting Started | https://github.com/gradiuscypher/infosec_getting_started | Resources, documentation and links to help people learn about infosec | learning |
| Infosec Reference | https://github.com/rmusser01/Infosec_Reference | Information Security reference material | learning |
| Pentest Wiki | https://github.com/nixawk/pentest-wiki | Free online security knowledge library for pentesters and researchers | learning, web |

## General

| List | URL | Description | Areas |
| --- | --- | --- | --- |
| Cybersources | https://github.com/bst04/CyberSources | Collection of all types of tools and resources for cybersecurity | learning |
| Security | https://github.com/sbilly/awesome-security | Collection of software, libraries, documents, books and resources about security | learning |
| Annual Security Reports | https://github.com/jacobdjwilson/awesome-annual-security-reports | Cybersecurity trends, insights and challenges from annual reports | learning |
