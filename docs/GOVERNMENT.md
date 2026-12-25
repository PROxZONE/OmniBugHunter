# Testing government and public-sector systems

There are two honest ways to test a government system: it is **yours** (or you were hired), or the agency publishes a **disclosure policy** that allows it. OmniBugHunter supports both, and refuses everything else.

> A public website is not an invitation to test it. In most countries, testing without permission is a crime, even with good intentions. This page is not legal advice.

| | Your own system or a contract | Public disclosure program (VDP) |
|---|---|---|
| Who | The agency's security team, or a hired tester | Any researcher who follows the policy |
| Permission in the scope file | `program.type`: `owner` or `contract`, plus `reference` | `program.type`: `vdp` or `bug_bounty`, plus `policy_url` |
| Depth | Everything, up to `--intrusive` | Active tests without waiting, load or changes to data |
| Internal networks and other ports | Yes, when listed | No |
| Speed | You decide | At most 2 requests per second, 3000 requests, 2 at a time |
| Personal data | Values are masked in the report | Values are masked, and **the scan stops** |

## 1. Test your own systems

```bash
ombh programs --scope owner --out scope.json      # or: --scope contract
```

Open `scope.json` and fill in four things:

1. `targets`: full addresses, for example `https://portal.agency.example`
2. `program.reference`: the asset record and approval, or the number of the signed agreement
3. `window`: the agreed time. Outside it, nothing is sent
4. `authorized`: `true`, with a short `authorization_note`

```bash
ombh scan --scope scope.json --html before.html                          # look only, sends no test values
ombh scan --scope scope.json --active --html report.html                 # the normal test
ombh scan --scope scope.json --active --intrusive --depth deep ...       # everything, on a test copy
```

For `--intrusive`, set `program.testing` to `"intrusive"` as well. It takes both the scope file and the command line, so nobody starts it by accident.

**Internal networks:** set `allow_local` to `true` and list the addresses. **App servers on other ports:** `"ports": "common"`, or a list. See [SERVERS.md](SERVERS.md).

**Capacity testing:** to see how much load your own system handles, use `ombh load` (add `"load"` to `program.allow`, or set `program.testing` to `"intrusive"`). It raises traffic in stages and stops as soon as the server shows strain. It is not a denial-of-service tool and is refused under a public disclosure policy. See [LOAD.md](LOAD.md).

**Access control needs two test accounts.** Create `alice` and `bob` with made-up data and put their session headers into `identities`. Many serious flaws in public services are of the kind "one citizen can open another citizen's file". Only two accounts can show that.

### A repeating routine

```bash
ombh scan --scope scope.json --active --html today.html
ombh diff --engagement own-system-test --fail-on-new      # what changed since the last scan?
ombh compliance --findings findings.json                  # count by OWASP category and NIST SP 800-53 control
```

`--fail-on-new` ends with an error when a new critical or high finding appears, so a scheduled job can raise an alarm. `--sarif` writes the format that code-scanning dashboards read.

Findings that are in CISA's list of **known exploited vulnerabilities** carry a mark and a due date. Fix them first: attackers already use them. In the United States, [Binding Operational Directive 26-04](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/41b445a) of June 2026 replaced the older directive 22-01. Check there which deadlines apply to you.

## 2. Test under a disclosure policy

```bash
ombh programs                              # 39 official programs
ombh programs --testing-only               # only those that permit testing
ombh programs us-gsa                       # rules and address of one program
ombh programs --scope us-gsa --out scope.json
```

Many programs only **accept reports**. They promise to read what you noticed, and they do not allow you to test. Examples are GOV.UK, CERT-In and NCIIPC in India, and most Australian agencies. For these the tool writes no scope file. Several other policies forbid scanners. You have to read the policy and set `automated_tools_allowed` to `true` yourself.

> The program list was compiled on 2026-12-24 from search-engine excerpts of the official pages. The pages themselves were not opened, and policies change. The policy at `policy_url` always wins.

When you find something:

```bash
ombh report --findings findings.json --scope scope.json --format vdp --out disclosure.md
```

The report contains what, where, how to reproduce and how to fix, without secrets or personal data. Send it to the address in the policy, and publish nothing before the agency agrees.

## What the tool refuses

- Government, military and intergovernmental addresses without a `program` block. It knows `.gov`, `.mil`, `.int` and national forms such as `gov.uk`, `gov.in`, `nic.in`, `gouv.fr`, `go.jp` and `europa.eu`. For a public body with an ordinary address, add `"government": true` yourself.
- Programs that forbid scanners or only accept reports
- `--active` when the permission covers reading only, and `--intrusive` under a public policy
- Anything outside `targets`, on another port, in `exclude`, or outside the agreed `window`
- Guessing passwords, flooding a server, or running exploit code. No option switches these on

## Before you start: checklist for agencies

- [ ] The system owner has approved the test in writing
- [ ] The hosting or cloud provider allows it
- [ ] Operations knows the time, the source address and the `contact` in the User-Agent
- [ ] There is a backup, or you test a copy
- [ ] Test accounts contain made-up data only
- [ ] It is clear where the report is stored and who may read it
- [ ] A [security.txt](https://www.rfc-editor.org/rfc/rfc9116) tells outsiders where to report. The `security_txt` check tests it
