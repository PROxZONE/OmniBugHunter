# Third-party data

OmniBugHunter itself is MIT licensed ([LICENSE](LICENSE)). It ships with this data from other projects:

| Data | File | Source | License | Changes |
|---|---|---|---|---|
| Known Exploited Vulnerabilities catalog | `ombh/intel/kev.json` | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), from [cisagov/kev-data](https://github.com/cisagov/kev-data) | CC0 1.0 | Reduced to 8 fields and stored as rows |
| Vulnerable JavaScript libraries | `ombh/intel/retirejs.json` | [RetireJS/retire.js](https://github.com/RetireJS/retire.js), Copyright 2026 Erlend Oftedal | Apache 2.0 ([text](LICENSES/Apache-2.0-retire.js.txt)) | Reduced to the fields the check uses, patterns converted for Python |
| Critical advisories | `ombh/intel/critical.json.gz` | [GitHub Advisory Database](https://github.com/github/advisory-database), from [OSV](https://osv.dev) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Only critical advisories; reduced to number, title (shortened), score, weakness and version ranges |
| Payload sets | `ombh/payloads.py` | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | MIT | Selected and grouped by topic |
| Resource list | `ombh/resources.py` | [Awesome-Hacking](https://github.com/Hack-with-Github/Awesome-Hacking) | See the source | Names and links, mapped to checks |

`ombh intel update` downloads the first two files again from the same sources. `ombh intel update --advisories` and `--nvd` download data from OSV and the NVD to your computer; it is not part of this repository. This product uses data from the NVD but is not endorsed or certified by the NVD.

Use of the CISA data does not mean that CISA or the U.S. Department of Homeland Security endorses this project.
The benchmark apps named in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) are not part of this repository. The script downloads them from their own projects.
