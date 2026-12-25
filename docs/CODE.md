# Source code and this computer

A scan from outside sees what the server answers. Many bugs are easier to see from inside: in the source code, in the build files, and on the computer itself. Nothing is run, changed or sent anywhere.

## Reading source code

```bash
ombh code ./my-project --html code.html
ombh code ./my-project --sure --fail-on high --sarif code.sarif     # in a build pipeline
```

![Terminal: ombh code lists eleven findings in a small shop, each with file, line and the text of the line](../assets/terminal-code.png)

### Back end and front end in one scan

```bash
ombh scan --scope scope.json --active --code ./my-project --html report.html
```

The program first reads the source. It takes the web addresses and parameters from it and tests them on the running site, also those that no page links to. Both kinds of findings end up in one report.

### What it looks for

| Part | Examples |
|---|---|
| **Paths from outside into dangerous calls** | SQL, commands, code, templates, files, addresses (SSRF), pages (XSS), redirects, NoSQL, LDAP, XPath, headers, XML, deserialization, mass assignment, prototype pollution. Followed through variables, lists, loops and functions, also in other files |
| **AI applications** | Answers of a model that reach a page, a database or a shell; open tools; documents that anyone may add |
| **Login and secrets** | Passwords and keys in the code, JWT mistakes, SAML and OAuth settings, session fixation, codes without a limit |
| **Cryptography** | MD5, DES, ECB, fixed keys, guessable random numbers, switched-off certificate checks |
| **Business logic and timing** | Money as floating point numbers, missing lower limits, check-then-pay races, locks in different order (deadlock), requests that can be sent twice |
| **Memory in C and C++** | Buffer overflow, use after free, double free, wrong index, integer overflow, format strings, unset variables |
| **Browser and mobile apps** | Raw HTML, tokens in local storage, WebView bridges, open Android parts, own address types, network on the main thread |
| **Smart contracts** | Reentrancy, `tx.origin`, unchecked calls |
| **Build and packages** | Vulnerable and malicious packages ([details](BUGS.md#hundreds-of-thousands-of-published-bugs)), private names in public indexes, install scripts, workflows that give secrets to strangers, unsigned releases |
| **Cloud and containers** | Dockerfiles, Compose, Kubernetes, Terraform and CloudFormation: privileged containers, host folders, open buckets, wildcard rights |
| **Loads that stop a server** | Slow regular expressions, zip and XML bombs, missing size limits. They are found by reading, never by trying |

Languages with path following: Python, JavaScript and TypeScript, PHP, Java and Kotlin, Go, Ruby, C#. Rules only: C, C++, Swift, Rust, Solidity, SQL, shell, HTML templates.

### Reading the result

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/report-code-dark.png">
  <img alt="HTML report of the scan above: findings by risk level, and a table with problem, place and fix" src="../assets/report-code-light.png">
</picture>

Each finding names file and line, the text of the line, where the value came from, and the fix. `likely` means that a path or a clear mistake was found. `heuristic` is a hint; `--sure` hides those.

Switch off a finding that you checked, with a comment on the same line or the line above:

```python
data = pickle.loads(blob)  # ombh: ignore[flow-deserialize] signed two lines above
```

The report counts how many were switched off. Tests and examples are skipped unless you add `--tests`.

**It is a reader, not a judge.** About one in ten safe pages of the OWASP benchmark for Python got a false alarm, and one in five of the one for Java ([numbers](BENCHMARKS.md#source-code)). Look at each finding before you change code.

## Checking this computer

```bash
ombh intel update --system      # once, and again every few days
ombh host --html host.html
```

![Terminal: ombh host lists installed packages with published security problems and the version that fixes them](../assets/terminal-host.png)

| Part | What is read |
|---|---|
| Processor flaws | What the Linux kernel says about Spectre, Meltdown, Foreshadow, ZombieLoad, RIDL, Retbleed, Downfall, Inception and others |
| Packages | Every installed package of Debian, Ubuntu and Alpine against the advisories of that system, so fixes without a new version number are understood. Without the download, only 18 famous bugs are compared by version number |
| Shell | The usual harmless test for Shellshock |
| Containers | Conditions for an escape: privileged mode, strong rights, the engine's control socket, folders of the host, no seccomp, the real root user |
| Settings | Memory protection, link protection, SSH, sudo, accounts without a password, files that everyone may change, tools with setuid, databases on every network |
| Windows | Registry settings that belong to EternalBlue, BlueKeep, PrintNightmare, Zerologon, PetitPotam and Follina |

It runs with the rights you have. As a normal user it cannot read some files, such as `/etc/shadow`; run it as root for the whole picture. To check another computer, run it there.
