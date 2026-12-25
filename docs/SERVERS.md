# Testing web servers and app servers

A website is more than its pages. Under it run a web server, an app server, a database and admin tools, and each of them can be the weak point. These checks look at that layer.

```json
{
  "targets": ["https://portal.example.org"],
  "ports": "common"
}
```

```bash
ombh scan --scope scope.json --active --checks server_software,signatures,services,tls,exposed_files,backup_files,framework_debug
```

Without `ports`, only the port of the target is touched. `"common"` is a built-in list of typical web, app server, database and admin ports. You can also write your own, for example `[22, 7001, 8080, 8443, 9990]`. When another web server answers on one of these ports, the file, console and version checks run there too.

## What is recognised

**Versions** (`server_software`): 49 products, compared with known vulnerabilities, CISA's exploited list and end-of-support dates. Among them:

| Kind | Products |
|---|---|
| Web servers | Apache HTTP Server, nginx, Microsoft IIS, Eclipse Jetty |
| App servers and platforms | Tomcat, WebLogic, JBoss/WildFly, ColdFusion, ASP.NET, PHP, Spring Boot, Struts, Werkzeug |
| Portals and CMS | Drupal, Joomla, WordPress, Liferay, SharePoint, Sitecore, DotNetNuke |
| Mail and file transfer | Exchange, Zimbra, Roundcube, MOVEit Transfer, GoAnywhere MFT |
| VPN and network edge | Citrix NetScaler, F5 BIG-IP, Fortinet FortiOS, Ivanti Connect Secure, PAN-OS |
| Public-sector software | GeoServer, SAP NetWeaver, vCenter |

**Consoles and leaks** (`signatures`): 208 signatures for admin consoles, open data services, default pages and files that should not be public.

| Group | Signatures | Examples |
|---|---|---|
| App servers | 46 | Tomcat Manager, JBoss JMX, WebLogic, WebSphere, GlassFish, Spring Boot data, Jolokia, H2, Telerik |
| Admin and data services | 57 | Jenkins, Kubernetes, Docker, Elasticsearch, Prometheus, Grafana, phpMyAdmin, Vault, Zabbix |
| Government systems | 33 | GeoServer, ArcGIS, Exchange, ADFS, VPN logins, SAP, PeopleSoft, server hardware, industrial controllers |
| Leaked files | 30 | Git data, `.env`, private keys, database dumps, backups, cloud logins |
| Web servers | 22 | Apache status, nginx status, HAProxy, Traefik, Envoy, folder lists, nginx alias mistake |
| CMS and portals | 20 | WordPress, Joomla, Moodle, CKAN, DSpace, Jira, Confluence |

**Open services** (`services`): databases (Redis, MongoDB, PostgreSQL, MySQL, SQL Server, Oracle, Cassandra), caches, message brokers, remote administration (SSH, RDP, VNC, Telnet, WinRM), file sharing (SMB, NFS, FTP, rsync), the Tomcat AJP connector, Java debug and RMI ports. The check asks one harmless question, such as `PING` for Redis, to see whether the service answers without a login.

**Encryption** (`tls`): certificate problems and expiry, SSL 3.0, TLS 1.0 and 1.1, weak ciphers, missing redirect to HTTPS.

**Attacks with a name** (`tls_attacks`, `shellshock`, `struts_ognl`, `spring4shell`, `text4shell`, `log4shell`, `smuggling`): Heartbleed, POODLE, BEAST, DROWN, FREAK, Logjam, ROBOT, CRIME, ROCA keys, unsafe renegotiation, Shellshock, the Struts bugs of the Equifax breach, Spring4Shell, Text4Shell, Log4Shell and request smuggling. Each test is harmless: a calculation, a length or a waiting time. The full list is in [BUGS.md](BUGS.md).

**Filters** (`request_filter`): when a web application firewall stands in front of the site, the report says that "nothing found" may only mean "blocked". Let the tester's address through, or test a copy without the filter. The SQL, XSS, redirect and path checks also try a few other spellings of the same harmless test. If one gets through, the report says that the filter hides the bug but does not fix it. The scanner does not change its address or its speed to stay unnoticed.

**Names and mail** (`domain`, `takeover`): SPF, DMARC, MTA-STS, DNSSEC, CAA, open zone transfers and names that point to a service nobody owns any more.

## Own templates

The checks also read your templates in `~/.ombh/templates`. Simple HTTP templates of the nuclei scanner can be imported:

```bash
pip install pyyaml
ombh templates import ./my-nuclei-templates --name mine
```

Templates that send attack traffic, guess passwords or need nuclei's own expression language are skipped, and the command says how many and why.

## Fresh vulnerability data

```bash
ombh intel status            # date of the bundled data
ombh intel update            # download the current CISA list and JavaScript library data
ombh intel update --nvd 2023-2026   # all critical problems of server products, by version
ombh intel search tomcat
```

## How to read the results

- **A version number is a lead, not proof.** Linux distributions often fix a bug without changing the version. These findings are marked `likely`. Ask the server's owner for the patch level.
- **Inside a private network, a reachable database is normal.** There, only services that answer without a login are reported.
- **"Reachable" is not "open".** A login page of an admin console is a medium or low finding. A console that works without login is critical.
- **The scanner does not run exploits.** It does not try CVE exploit code or default passwords, so it cannot tell you whether a password is weak.
