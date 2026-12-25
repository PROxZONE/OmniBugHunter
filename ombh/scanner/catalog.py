"""Topic and CWE of every check, and the check table shown in docs/CHECKS.md."""

from __future__ import annotations

from .base import check_catalog

# topic -> {check: CWE numbers}
TOPICS: dict[str, dict[str, tuple[int, ...]]] = {
    "Injection": {
        "sqli": (89,), "nosqli": (943,), "xss": (79,), "stored_xss": (79,), "ssti": (1336, 134), "cmdi": (78,),
        "code_injection": (95,), "path_traversal": (22,), "xxe": (611, 776), "xpath": (643,), "xslt": (91,), "ldap": (90,),
        "crlf_injection": (93,), "ssi_esi": (97,), "log4shell": (917,), "hpp": (235,),
        "second_order_sqli": (89,), "shellshock": (78,), "struts_ognl": (917,), "spring4shell": (94,), "text4shell": (94,),
    },
    "AI applications": {"llm_injection": (1427,), "rag_injection": (1427,), "llm_output": (79,)},
    "Requests and redirects": {"ssrf": (918,), "open_redirect": (601,), "host_header": (644,), "smuggling": (444,), "dns_rebinding": (350,)},
    "Access control": {
        "bola": (639,), "bola_write": (639,), "idor": (639, 862, 915), "hidden_fields": (915,), "missing_auth": (306,),
        "forbidden_bypass": (863,), "verb_tampering": (650,),
    },
    "Login, sessions and tokens": {
        "auth": (204, 307, 384), "jwt": (347, 521, 613), "type_juggling": (843,), "reset_poisoning": (640,),
        "cookies": (614, 1004, 1275), "csrf": (352,), "websocket_origin": (1385,),
        "oauth": (345, 352, 598, 601), "saml": (347,), "mfa": (304, 307), "predictable_session": (330,), "padding_oracle": (209,),
    },
    "Business logic": {"business_logic": (840,), "workflow": (294, 840, 841)},
    "APIs": {"openapi": (200,), "graphql": (200,), "graphql_settings": (200, 352, 598, 770), "jsonp": (346,), "cors": (942,)},
    "Uploads, caches and deserialization": {
        "file_upload": (434,), "cache_poisoning": (444,), "cache_deception": (525,), "deserialization": (502,),
        "unsafe_deserialization": (502,), "viewstate": (345,),
    },
    "Browser side": {
        "dom_xss": (79,), "vulnerable_js": (1395,), "resource_integrity": (319, 353), "source_maps": (540,), "headers": (200, 319, 693, 1021),
        "prototype_pollution": (1321,), "server_prototype_pollution": (1321,), "post_message": (201, 346), "dom_clobbering": (79,),
    },
    "Web servers, app servers and network": {
        "server_software": (1104, 1395), "signatures": (306, 538), "services": (306, 668), "tls": (295, 298, 319, 326, 327),
        "http_methods": (650, 693), "framework_debug": (215,), "templates": (1395,),
        "tls_attacks": (125, 203, 295, 310, 326, 338, 757), "request_filter": (),
    },
    "DNS, mail and contact": {"domain": (200, 290, 295, 319, 345), "takeover": (350,), "security_txt": (1059,)},
    "Leaks": {
        "exposed_files": (527, 538), "backup_files": (527, 530, 538), "source_disclosure": (540,), "stack_traces": (209,),
        "secrets": (798,), "sensitive_data": (359, 522),
    },
}
NEEDS = {
    "network": "ports in the scope file", "state_change": "permission to change data", "intrusive": "",
    "time_based": "permission for time delays", "load": "permission for load",
}


def markdown() -> str:
    rows = {r["name"]: r for r in check_catalog()}
    out = [f"{len(rows)} checks in {len(TOPICS)} topics.", ""]
    for topic, checks in TOPICS.items():
        out += [f"### {topic}", "", "| Check | Risk | CWE | What it does |", "|---|---|---|---|"]
        for name, cwes in checks.items():
            row = rows[name]
            needs = ", ".join(NEEDS[n] for n in row["needs"] if NEEDS[n])
            text = row["description"].replace("|", "\\|") + (f". Needs {needs}" if needs else "")
            out.append(f"| `{name}` | {row['risk']} | {', '.join(f'CWE-{c}' for c in cwes)} | {text} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"
