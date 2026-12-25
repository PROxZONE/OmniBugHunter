# Named bugs and bug classes

Which famous bugs and which kinds of mistakes can this program find, and how sure is the result? `ombh bugs` answers that from a catalogue that a test checks against the code.

```bash
ombh bugs                              # everything
ombh bugs show heartbleed              # what finds it, how, and the command to type
ombh bugs list --sure no               # what this program cannot test
ombh bugs coverage --compare my-list.csv   # look up every row of your own bug list
ombh bugs matrix --csv plan.csv        # every class in every kind of system, as a test plan
```

![Terminal: ombh bugs show log4shell and the start of ombh bugs list](../assets/terminal-bugs.png)

## How much is covered

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/coverage-dark.png">
  <img alt="Two bars with the numbers of the table below" src="../assets/coverage-light.png">
</picture>

| | Proof | Likely | Hint | Cannot be tested | Together |
|---|---|---|---|---|---|
| Bugs with a name | 23 | 40 | 10 | 31 | 104 |
| Classes of mistakes | 48 | 35 | 7 | 0 | 90 |

- **Proof:** a harmless proof on the running system, or a statement of the system itself. Example: the server solves a random calculation.
- **Likely:** a version, a setting, or a path through the source code. Example: the installed package is older than the fixed one.
- **Hint:** a sign that a person should look at.
- **Cannot be tested:** the entry says what to do instead.

"Covered" means that there is a test for this kind of mistake. It does not mean that every such mistake is found. [BENCHMARKS.md](BENCHMARKS.md) shows measured hit rates.

### What no program like this can test

- **Radio and chips:** SweynTooth, BrakTooth, BLEEDINGBIT, Rowhammer, TPM-FAIL, Plundervolt. They need special hardware next to the device, or a firmware update from its maker.
- **Network software inside small devices:** Ripple20, AMNESIA:33, NAME:WRECK, URGENT/11. Ask the maker of the device.
- **Unknown bugs inside browser engines** (JIT, sandbox, WebRTC). Finding those takes a fuzzer that runs for weeks on the engine's own source code.
- **Attacks on somebody else's cloud that were fixed there:** Cloudbleed, ChaosDB.

### Corrected numbers

Some lists on the internet give wrong CVE numbers. Every number in the catalogue was compared with the text in the NVD: Cloudbleed and ChaosDB never got one, CVE-2017-5715 is Spectre, CVE-2021-41184 is jQuery UI, CVE-2021-29425 is Apache Commons IO (not NUMBER:JACK), CVE-2021-31886 is NUCLEUS:13 (not INFRA:HALT), and Pixnapping is CVE-2025-48561.

## Hundreds of thousands of published bugs

The catalogue is for famous bugs. All others are published as advisories, and this program can keep them on your computer:

```bash
ombh intel update --advisories          # PyPI, npm, Go, Maven, RubyGems, crates.io, Packagist, NuGet, GitHub Actions
ombh intel update --advisories PyPI,npm # only these
ombh intel update --system              # the packages of this Linux system, for "ombh host" (Ubuntu: 1 GB, Debian: 95 MB)
ombh intel update --nvd 2002-2026       # servers and other products with a score of 9.0 or more
ombh intel update --nvd 2025,2026 --min-score 7
```

| Source | Content | Size on 2026-12-25 |
|---|---|---|
| Bundled with the program | Critical advisories of the GitHub Advisory Database | 4,389 advisories |
| [OSV](https://osv.dev), nine package systems | GitHub, PyPA, Go and RustSec advisories, and known malicious packages | 295,347 records, most of them malicious npm packages |
| OSV, Linux distributions | Debian, Ubuntu and Alpine, with the exact fixed package version | 61,461 for Debian 12, 39,826 for Ubuntu 24.04, 6,895 for Alpine 3.20 |
| [NVD](https://nvd.nist.gov) | Products and versions for every CVE. You choose the years and the lowest score | 61,792 entries with a score of 9.0 or more in all years since 2002, 54 MB on disk |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Bugs used in real attacks | Bundled, refreshed with `ombh intel update` |

They are used in four places:

| Where | What is compared |
|---|---|
| `ombh code` | Every exact version in lock files: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.mod`, `pom.xml`, Gradle files, `Gemfile.lock`, `Cargo.lock`, `composer.lock`, `packages.lock.json`, project files of .NET, and GitHub workflows |
| `ombh host` | Every installed package of a Debian, Ubuntu or Alpine system |
| `ombh scan`, check `vulnerable_js` | JavaScript libraries seen on the site |
| `ombh scan`, check `server_software` | Server versions (needs the NVD data) |

Search and look up by hand:

```bash
ombh bugs search log4j --severity critical
ombh bugs package npm lodash 4.17.20
```

**Your package list stays with you.** The files are downloaded whole, and the comparison happens on your computer. A download that is damaged, too small or no longer looked after is refused, and the old data stays. The report says how old the data is.
