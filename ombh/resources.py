"""Curated security resource catalog distilled from Hack-with-Github/Awesome-Hacking.

Awesome-Hacking: https://github.com/Hack-with-Github/Awesome-Hacking (MIT)

The catalog lists every "awesome list" linked from the Awesome-Hacking README and
maps each one to the OmniBugHunter check areas it supports. It is reference data:
nothing here is fetched at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass

AWESOME_HACKING_URL = "https://github.com/Hack-with-Github/Awesome-Hacking"

AREA_GUIDE: dict[str, str] = {
    "web": "Web checks: sqli, xss, ssti, cmdi, path_traversal, nosqli, ldap, hpp, open_redirect, crlf_injection, host_header",
    "api": "API checks: api, graphql, openapi, csrf, http_methods",
    "auth": "Authentication checks: auth, authz, idor, jwt, type_juggling, viewstate, deserialization",
    "injection": "Payload library (ombh payloads): sqli, xss, ssti.<lang>, cmdi, path_traversal, ldap, nosql, crlf, open_redirect, ssrf, jwt, cors, xslt",
    "payloads": "Payload library (ombh payloads) and payload-driven probes",
    "headers": "Passive checks: headers, cookies, cors, exposed_files, backup_files, framework_debug, source_disclosure",
    "business": "Business logic checks: business_logic (price, quantity, coupon, refund tampering), race",
    "wordlists": "Candidate paths, parameters and fuzzing for discovery, backup_files and source_disclosure",
    "discovery": "Crawling, asset discovery and endpoint mapping (ombh/scanner/discovery.py)",
    "labs": "Local vulnerable fixtures: OmniLab (ombh lab) and evals/golden.json",
    "ai": "AI triage (ombh triage), prompt playbooks and prompt-injection awareness",
    "cloud": "CI/CD and cloud attack surface review",
    "network": "Network, telecom, RF and VoIP protocols",
    "hardware": "Embedded, IoT, ICS, vehicle and drone security",
    "forensics": "Malware analysis, forensics, incident response and honeypots",
    "threat_intel": "Threat intelligence, IOCs, detection engineering, YARA and Suricata rules",
    "osint": "Open-source intelligence and scoping/asset discovery",
    "red_team": "Red team tooling, command-line craft, social engineering and physical security",
    "crypto": "Cryptography references and password cracking",
    "reverse": "Reverse engineering, fuzzing and binary/kernel exploitation",
    "exploit": "Known CVE proofs-of-concept for validating findings",
    "static": "Static analysis and code review tooling",
    "learning": "Guides, training labs, talks and reference material",
    "mobile": "Android, iOS and macOS security",
}


@dataclass(frozen=True)
class Resource:
    name: str
    url: str
    category: str
    description: str
    areas: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "url": self.url,
            "category": self.category,
            "description": self.description,
            "areas": list(self.areas),
        }


_ENTRIES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    ("Android Security", "https://github.com/ashishb/android-security-awesome", "Mobile", "Collection of Android security related resources", ("mobile",)),
    ("AppSec", "https://github.com/paragonie/awesome-appsec", "Web & AppSec", "Resources for learning about application security", ("learning", "web")),
    ("Asset Discovery", "https://github.com/redhuntlabs/Awesome-Asset-Discovery", "Recon & Discovery", "Resources that help during the asset discovery phase of a security assessment", ("osint", "discovery")),
    ("Bug Bounty", "https://github.com/djadmin/awesome-bug-bounty", "Bug Bounty", "List of bug bounty programs and write-ups from bug bounty hunters", ("learning", "web")),
    ("Cellular Hacking", "https://github.com/W00t3k/Awesome-Cellular-Hacking", "Network & RF", "Hacking research in the 3G/4G/5G cellular security space", ("network",)),
    ("CI/CD Attacks", "https://github.com/TupleType/awesome-cicd-attacks", "Cloud & CI/CD", "Offensive research of CI/CD systems and deployment processes", ("cloud",)),
    ("CTF", "https://github.com/apsdehal/awesome-ctf", "Learning", "List of CTF frameworks, libraries, resources and software", ("learning",)),
    ("Cyber Security University", "https://github.com/brootware/awesome-cyber-security-university", "Learning", "Free educational resources that focus on learning cybersecurity by doing", ("learning", "labs")),
    ("Cyber Skills", "https://github.com/joe-shenouda/awesome-cyber-skills", "Learning", "Curated list of hacking environments where you can train your cyber skills legally and safely", ("learning", "labs")),
    ("Cybersources", "https://github.com/bst04/CyberSources", "General", "Collection of all types of tools and resources for cybersecurity", ("learning",)),
    ("Detection Engineering", "https://github.com/infosecB/awesome-detection-engineering", "Detection", "Resources for designing, building and operating detective cybersecurity controls", ("threat_intel",)),
    ("DevSecOps", "https://github.com/devsecops/awesome-devsecops", "Cloud & CI/CD", "List of awesome DevSecOps tools built with community contributions", ("cloud", "static")),
    ("Drone Hacking", "https://github.com/nicholasaleks/Awesome-Drone-Hacking", "Hardware & IoT", "List of drone hacking tools and resources", ("hardware", "network")),
    ("Embedded and IoT Security", "https://github.com/fkie-cad/awesome-embedded-and-iot-security", "Hardware & IoT", "Curated resources about embedded and IoT security", ("hardware",)),
    ("Fuzzing", "https://github.com/secfigo/Awesome-Fuzzing", "Reverse Engineering", "Fuzzing resources for learning fuzzing and early phases of exploit development", ("reverse",)),
    ("Hacking", "https://github.com/carpedm20/awesome-hacking", "Learning", "List of awesome hacking tutorials, tools and resources", ("learning",)),
    ("Honeypots", "https://github.com/paralax/awesome-honeypots", "Detection", "List of honeypot resources", ("threat_intel", "forensics")),
    ("Incident Response", "https://github.com/meirwah/awesome-incident-response", "Malware & Forensics", "List of tools for incident response", ("forensics",)),
    ("Industrial Control System Security", "https://github.com/hslatman/awesome-industrial-control-system-security", "Hardware & IoT", "Resources related to Industrial Control System (ICS) security", ("hardware", "network")),
    ("InfoSec", "https://github.com/onlurking/awesome-infosec", "Learning", "List of awesome infosec courses and training resources", ("learning",)),
    ("IoT and Hardware Security", "https://github.com/kayranfatih/awesome-iot-and-hardware-security", "Hardware & IoT", "Tools, books, resources and software about IoT and hardware security", ("hardware",)),
    ("Mainframe Hacking", "https://github.com/samanL33T/Awesome-Mainframe-Hacking", "Network & RF", "Mainframe hacking and pentesting resources", ("network",)),
    ("Malware Analysis", "https://github.com/rshipp/awesome-malware-analysis", "Malware & Forensics", "List of awesome malware analysis tools and resources", ("forensics",)),
    ("Malware Persistence", "https://github.com/Karneades/awesome-malware-persistence", "Malware & Forensics", "Techniques adversaries use to maintain system access across restarts", ("forensics", "threat_intel")),
    ("Node.js Security", "https://github.com/lirantal/awesome-nodejs-security", "Web & AppSec", "Tools, security incidents and resources around Node.js security", ("web", "api", "static")),
    ("OSINT", "https://github.com/jivoi/awesome-osint", "Recon & Discovery", "Open Source Intelligence (OSINT) tools and resources", ("osint", "discovery")),
    ("OSX and iOS Security", "https://github.com/ashishb/osx-and-ios-security-awesome", "Mobile", "OSX and iOS related security tools", ("mobile",)),
    ("Password Cracking", "https://github.com/n0kovo/awesome-password-cracking", "Crypto & Passwords", "Tools and resources for recovering passwords", ("crypto", "auth")),
    ("Pcaptools", "https://github.com/caesar0301/awesome-pcaptools", "Network & RF", "Tools to process network traces", ("network",)),
    ("Pentest", "https://github.com/enaqx/awesome-pentest", "Red Team & Pentest", "Penetration testing resources, tools and other shiny things", ("red_team", "web")),
    ("PHP Security", "https://github.com/ziadoz/awesome-php#security", "Web & AppSec", "PHP libraries for secure random numbers, encryption and vulnerability scanning", ("web", "injection", "auth")),
    ("Prompt Injection", "https://github.com/Joe-B-Security/awesome-prompt-injection", "AI Security", "Prompt injection vulnerabilities targeting AI and LLM systems", ("ai",)),
    ("Real-time Communications hacking & pentesting resources", "https://github.com/EnableSecurity/awesome-rtc-hacking", "Network & RF", "VoIP, WebRTC and VoLTE security topics", ("network",)),
    ("Red Teaming Toolkit", "https://github.com/infosecn1nja/Red-Teaming-Toolkit", "Red Team & Pentest", "Open-source security tools for red teamers and threat hunters", ("red_team",)),
    ("Reinforcement Learning for Cyber Security", "https://github.com/Kim-Hammar/awesome-rl-for-cybersecurity", "AI Security", "Reinforcement learning resources for security", ("ai",)),
    ("Reversing", "https://github.com/HACKE-RC/awesome-reversing", "Reverse Engineering", "Resources to learn reverse engineering from the start", ("reverse",)),
    ("Sec Talks", "https://github.com/PaulSec/awesome-sec-talks", "Learning", "List of awesome security talks", ("learning",)),
    ("SecLists", "https://github.com/danielmiessler/SecLists", "Payloads & Wordlists", "Collection of multiple types of lists used during security assessments", ("wordlists", "discovery")),
    ("Security", "https://github.com/sbilly/awesome-security", "General", "Collection of software, libraries, documents, books and resources about security", ("learning",)),
    ("Social Engineering", "https://github.com/giuliacassara/awesome-social-engineering", "Red Team & Pentest", "List of awesome social engineering resources", ("red_team",)),
    ("Static Analysis", "https://github.com/analysis-tools-dev/static-analysis", "Cloud & CI/CD", "Static analysis tools, linters and code quality checkers for many languages", ("static", "cloud")),
    ("The Art of Hacking Series", "https://github.com/The-Art-of-Hacking/h4cker", "Learning", "Thousands of cybersecurity-related references and resources", ("learning",)),
    ("Threat Intelligence", "https://github.com/hslatman/awesome-threat-intelligence", "Detection", "List of awesome threat intelligence resources", ("threat_intel",)),
    ("Vehicle Security", "https://github.com/jaredthecoder/awesome-vehicle-security", "Hardware & IoT", "Resources for learning about vehicle security and car hacking", ("hardware",)),
    ("Web Hacking", "https://github.com/infoslack/awesome-web-hacking", "Web & AppSec", "List of web application security resources", ("web", "api", "auth", "business")),
    ("Web3 Security", "https://github.com/Anugrahsr/Awesome-web3-Security", "Web & AppSec", "Web3 security materials and resources for pentesters and bug hunters", ("web", "crypto")),
    ("YARA", "https://github.com/InQuest/awesome-yara", "Detection", "List of awesome YARA rules, tools and people", ("threat_intel", "forensics")),
    ("AI Security", "https://github.com/DeepSpaceHarbor/Awesome-AI-Security", "AI Security", "Curated list of AI security resources", ("ai",)),
    ("Annual Security Reports", "https://github.com/jacobdjwilson/awesome-annual-security-reports", "General", "Cybersecurity trends, insights and challenges from annual reports", ("learning",)),
    ("API Security Checklist", "https://github.com/shieldfy/API-Security-Checklist", "Web & AppSec", "Checklist of the most important countermeasures when designing, testing and releasing an API", ("api", "auth")),
    ("APT Notes", "https://github.com/kbandla/APTnotes", "Detection", "Public documents, whitepapers and articles about APT campaigns", ("threat_intel",)),
    ("Bug Bounty Reference", "https://github.com/ngalongc/bug-bounty-reference", "Bug Bounty", "Bug bounty write-ups categorized by bug nature", ("learning", "web", "business")),
    ("Capsulecorp Pentest", "https://github.com/r3dy/capsulecorp-pentest", "Vulnerable Labs", "Vagrant+Ansible virtual network penetration testing lab", ("labs",)),
    ("Cryptography", "https://github.com/sobolevn/awesome-cryptography", "Crypto & Passwords", "Cryptography resources and tools", ("crypto",)),
    ("CVE PoC", "https://github.com/trickest/cve", "Exploit & Vuln Data", "CVE Proof of Concepts (PoCs) updated daily by Trickest", ("exploit", "web")),
    ("Detection Lab", "https://github.com/clong/DetectionLab", "Vulnerable Labs", "Vagrant and Packer scripts to build a lab environment with security tooling and logging", ("labs", "threat_intel")),
    ("Executable Packing", "https://github.com/packing-box/awesome-executable-packing", "Reverse Engineering", "Resources about executable packing and unpacking", ("reverse", "forensics")),
    ("Forensics", "https://github.com/Cugu/awesome-forensics", "Malware & Forensics", "List of awesome forensic analysis tools and resources", ("forensics",)),
    ("Free Programming Books", "https://github.com/EbookFoundation/free-programming-books", "Learning", "Free programming books for developers", ("learning",)),
    ("Hacker101", "https://github.com/Hacker0x01/hacker101", "Learning", "A free class for web security by HackerOne", ("learning", "labs", "web")),
    ("Infosec Getting Started", "https://github.com/gradiuscypher/infosec_getting_started", "Learning", "Resources, documentation and links to help people learn about infosec", ("learning",)),
    ("Infosec Reference", "https://github.com/rmusser01/Infosec_Reference", "Learning", "Information Security reference material", ("learning",)),
    ("IOC", "https://github.com/sroberts/awesome-iocs", "Detection", "Collection of sources of indicators of compromise", ("threat_intel",)),
    ("Linux Kernel Exploitation", "https://github.com/xairy/linux-kernel-exploitation", "Reverse Engineering", "Links related to Linux kernel fuzzing and exploitation", ("reverse",)),
    ("Machine Learning for Cyber Security", "https://github.com/jivoi/awesome-ml-for-cybersecurity", "AI Security", "Tools and resources related to the use of machine learning for cyber security", ("ai",)),
    ("Payloads", "https://github.com/foospidy/payloads", "Payloads & Wordlists", "Collection of web attack payloads", ("injection", "payloads")),
    ("PayloadsAllTheThings", "https://github.com/swisskyrepo/PayloadsAllTheThings", "Payloads & Wordlists", "Useful payloads and bypasses for web application security and pentest/CTF", ("injection", "payloads", "auth", "web")),
    ("Pentest Wiki", "https://github.com/nixawk/pentest-wiki", "Learning", "Free online security knowledge library for pentesters and researchers", ("learning", "web")),
    ("Probable Wordlists", "https://github.com/berzerk0/Probable-Wordlists", "Payloads & Wordlists", "Wordlists sorted by probability for password generation and testing", ("wordlists", "crypto")),
    ("Red Team Physical Tools", "https://github.com/DavidProbinsky/RedTeam-Physical-Tools", "Red Team & Pentest", "Tools for physical security, red teaming and tactical covert entry", ("red_team",)),
    ("Reverse Engineering", "https://github.com/onethawt/reverseengineering-reading-list", "Reverse Engineering", "Reverse engineering articles, books and papers", ("reverse",)),
    ("RFSec-ToolKit", "https://github.com/cn0xroot/RFSec-ToolKit", "Network & RF", "Radio Frequency communication protocol hack tools", ("network", "hardware")),
    ("Security Cheatsheets", "https://github.com/OWASP/CheatSheetSeries", "Web & AppSec", "OWASP Cheat Sheet Series for application security", ("web", "api", "auth", "headers")),
    ("Shell", "https://github.com/alebcay/awesome-shell", "Red Team & Pentest", "Command-line frameworks, toolkits, guides and gizmos", ("red_team",)),
    ("Suricata", "https://github.com/satta/awesome-suricata", "Detection", "Suricata IDS/IPS and network security monitoring resources", ("threat_intel", "network")),
    ("ThreatHunter-Playbook", "https://github.com/OTRF/ThreatHunter-Playbook", "Detection", "A threat hunter's playbook for hunting campaigns", ("threat_intel",)),
    ("Tor", "https://github.com/polycarbohydrate/awesome-tor", "Network & RF", "Resources about the Tor network and anonymous communication", ("network", "osint")),
    ("Vulhub", "https://github.com/vulhub/vulhub", "Vulnerable Labs", "Pre-built vulnerable environments based on Docker Compose", ("labs",)),
    ("Web Security", "https://github.com/qazbnm456/awesome-web-security", "Web & AppSec", "Curated list of web security materials and resources", ("web", "api", "auth")),
)

RESOURCES: tuple[Resource, ...] = tuple(Resource(name, url, category, description, areas) for name, url, category, description, areas in _ENTRIES)


def categories() -> list[str]:
    return sorted({r.category for r in RESOURCES})


def areas() -> list[str]:
    return list(AREA_GUIDE)


def area_guide(area: str) -> str:
    return AREA_GUIDE.get(area, "")


def search_resources(query: str = "", area: str = "", category: str = "") -> list[Resource]:
    needle = query.strip().lower()
    wanted_area = area.strip().lower()
    wanted_category = category.strip().lower()
    hits: list[Resource] = []
    for resource in RESOURCES:
        if wanted_area and wanted_area not in resource.areas:
            continue
        if wanted_category and resource.category.lower() != wanted_category:
            continue
        if needle:
            haystack = " ".join((resource.name, resource.description, resource.category, " ".join(resource.areas), resource.url)).lower()
            if needle not in haystack:
                continue
        hits.append(resource)
    return hits


def get_resource(name: str) -> Resource | None:
    key = name.strip().lower()
    for resource in RESOURCES:
        if resource.name.lower() == key or resource.url.rstrip("/").lower().endswith("/" + key):
            return resource
    return None


def area_summary() -> dict[str, list[str]]:
    return {area: [r.name for r in RESOURCES if area in r.areas] for area in AREA_GUIDE}


def to_catalog() -> dict[str, object]:
    return {
        "source": AWESOME_HACKING_URL,
        "count": len(RESOURCES),
        "areas": AREA_GUIDE,
        "resources": [r.as_dict() for r in RESOURCES],
    }
