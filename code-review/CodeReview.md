# Code Review: CrowdSec Security Engine
**CSCI-8420 Software Security Engineering · Group 2**
Leonard Meredith (lead) · Kowshik Chowdhury · Mujib Latifi · Trung Phan · Hrudhay Rao Chepyala

## Part 1: Code Review

### Code review strategy

CrowdSec is too large to review line by line. At release v1.8.1, the `pkg/` and `cmd/` directories hold about 144,000 lines of non-test Go across 33 top-level packages, and roughly 87,000 lines remain after removing generated database and API model code. We therefore combined three approaches:

1. **Scenario-based scope.** We reviewed only the code behind the misuse cases, assurance claims and threat-model flows from our earlier assignments. Each team member reviewed the code behind the DFD they built in the threat modeling assignment, so the reviewer already knew the data flows and the open questions.
2. **Weakness-based checklist.** We chose ten CWEs that fit CrowdSec's language (Go), architecture (a REST API between agents, bouncers and the Local API) and supply chain (detection content and blocklists downloaded from the internet). Reviewers looked for these specifically instead of reading for anything that might be wrong.
3. **Multiple automated tools.** No single scanner covers dependencies, Go-specific security rules and data-flow analysis, so we ran four and triaged their results against our scope.

All reviews target **CrowdSec v1.8.1**, the same release used for the threat modeling mitigation review, so findings can be compared directly with that work. Every finding links to a file and line at the v1.8.1 tag.

#### Scope

| Area | Use cases / misuse cases | Claim | Files reviewed (v1.8.1) | Reviewer |
|---|---|---|---|---|
| Log ingestion and agent login (DFD-1) | UC-1: MC-1.1, MC-1.2, MC-1.3; UC-3: MC-3.3, MC-3.4 | C1, C3 | `pkg/acquisition/modules/` (file, syslog, http, kubernetesaudit), `pkg/parser/`, `pkg/apiserver/middlewares/v1/jwt.go`, `pkg/apiserver/middlewares/v1/body_limit.go` | Kowshik Chowdhury |
| Decisions and bouncer/machine authentication (DFD-2) | UC-3: MC-3.1, MC-3.2; UC-4: MC-4.2, MC-4.3 | C3, C4 | `pkg/apiserver/controllers/v1/decisions.go`, `pkg/apiserver/controllers/v1/alerts.go`, `pkg/apiserver/middlewares/v1/api_key.go`, `pkg/apiserver/middlewares/v1/tls_auth.go`, `pkg/database/bouncers.go`, `pkg/database/machines.go` | Mujib Latifi |
| Hub content and cloud services (DFD-3) | UC-4: MC-4.1; UC-5: MC-5.1, MC-5.2, MC-5.3, MC-5.4 | C4, C5 | `pkg/cwhub/`, `pkg/hubops/`, `pkg/apiserver/apic.go`, `pkg/apiserver/papi.go`, `pkg/apiserver/papi_cmd.go`, `build/debian/hubupdate.sh` | Trung Phan |
| Whole codebase (automated) | All | All | `./...` at v1.8.1, triaged down to the files above | Hrudhay Rao Chepyala |

Out of scope: bouncer implementations, which live in separate repositories; the AppSec rule engine internals; and cloud-side services (CAPI, Console, Hub CDN), which we can only observe through the client code.

#### CWE checklist

| CWE | Name | Why it matters for CrowdSec | Where to look | Related earlier finding |
|---|---|---|---|---|
| [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | Missing Authorization | Any validated machine credential may be able to change or delete every ban | Decision and alert controllers | Threat modeling D1-09 |
| [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | Improper Restriction of Excessive Authentication Attempts | Login and enrollment endpoints face password guessing | `jwt.go`, API server middleware | D1-08 |
| [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | Cleartext Transmission of Sensitive Information | Credentials and the decision stream cross the network in multi-host setups | TLS configuration and API client | D1-05, D2-08 |
| [CWE-299](https://cwe.mitre.org/data/definitions/299.html) | Improper Check for Certificate Revocation | A revoked agent or bouncer certificate must stop working | `tls_auth.go` | D2-07 |
| [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Download of Code Without Integrity Check | Parsers, scenarios and data files are downloaded and loaded into the engine | `pkg/cwhub/`, `pkg/hubops/` | D3-S4 |
| [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | Insufficient Verification of Data Authenticity | Hub index, decisions and community blocklists are trusted on the strength of TLS alone | `pkg/cwhub/`, `apic.go`, `papi.go` | D3-S1, D2-09 |
| [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | Insufficient Logging | Repudiation appeared on every DFD; failed integrity checks may go unreported | Controllers, `cwhub`, `hubupdate.sh` | D1-12, D3-S3 |
| [CWE-409](https://cwe.mitre.org/data/definitions/409.html) / [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | Improper Handling of Highly Compressed Data / Uncontrolled Resource Consumption | Network log inputs and the API accept compressed bodies from untrusted senders | `body_limit.go`, acquisition modules | D1-02, D1-07 |
| [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Execution with Unnecessary Privileges | The engine parses attacker-controlled input while running as root | Service unit, process setup | D3-19 |
| [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) | Inefficient Regular Expression Complexity | Grok and regex parsers run against attacker-controlled log lines | `pkg/parser/` | MC-1.2 |

Reviewers also recorded three closely related weaknesses where they came up: [CWE-20](https://cwe.mitre.org/data/definitions/20.html) (Improper Input Validation), [CWE-613](https://cwe.mitre.org/data/definitions/613.html) (Insufficient Session Expiration, for bouncer API keys) and [CWE-354](https://cwe.mitre.org/data/definitions/354.html) (Improper Validation of Integrity Check Value, for hub hash mismatches).

#### Automated tools

| Tool | What it finds | Why we chose it | Output |
|---|---|---|---|
| [gosec](https://github.com/securego/gosec) | Go-specific security rule violations, each tagged with a CWE | Built for Go; its CWE tags map directly to our checklist | `code-review/tool-output/` |
| [Semgrep](https://semgrep.dev/) (`p/golang`, `p/secrets`) | Pattern-based bugs and hard-coded secrets | Fast, broad rule sets; catches patterns gosec does not cover | `code-review/tool-output/` |
| [govulncheck](https://go.dev/doc/tutorial/govulncheck) | Known vulnerabilities in dependencies | Reports only vulnerable functions the code actually calls, which cuts noise | `code-review/tool-output/` |
| [CodeQL](https://codeql.github.com/) (GitHub code scanning on a fork) | Data-flow issues such as tainted input reaching a sensitive call | Follows data across functions, which pattern tools cannot | `code-review/tool-output/` |

#### Manual review process

1. Each reviewer reads their scoped files against the CWE checklist, starting from the entry points in their DFD (HTTP handlers, file readers, download functions) and following the data inward.
2. Tool results that fall inside a reviewer's files are handed to that reviewer, who confirms each one or marks it a false positive.
3. Where an AI assistant helps with manual review, every claim it makes must point to a specific file and line at v1.8.1 or be marked as unverified. We adopted this rule in the threat modeling assignment after unsupported AI claims proved unreliable.
4. Every finding is recorded in the shared template with a CWE, a v1.8.1 permalink and a link back to the misuse case, claim or threat it affects.

#### Severity and status

- **Severity:** *High* means an attacker with network access or one low-privilege credential can take control of enforcement or detection. *Medium* means they can change data or cause downtime. *Low* means they can only read data, or need root on a CrowdSec host first.
- **Status:** *Confirmed* (verified in the code), *False positive* (the reported pattern is not exploitable here, with the reason) or *Needs review* (plausible but not yet verified).

### Challenges we expected

1. **Size.** About 87,000 lines of hand-written Go across 33 packages, far more than five people can read in the time available.
2. **Tool noise.** Security linters report many low-value results in a codebase this size, such as unchecked errors and file paths built from variables. Separating real issues from noise takes time.
3. **The bugs that matter may not be the kind tools find.** Go is memory-safe, so classic memory-corruption bugs are unlikely. The threat modeling work suggested the important weaknesses are in authorization logic, integrity checking and default configuration, which pattern-based tools rarely catch.
4. **Secure option versus secure default.** Many CrowdSec protections exist but are switched off by default, such as TLS and certificate revocation lists. A finding has to make clear whether the code is missing a control or only the default is unsafe.
5. **Unfamiliar code.** None of us had worked in the CrowdSec codebase before this course.
6. **Unreliable AI output.** AI assistants can state guesses as confidently as facts.
7. **Moving target.** CrowdSec releases often, so line references can go stale.

### How our strategy addresses those challenges

| Challenge | How the strategy addresses it |
|---|---|
| Size | Scenario-based scope limits review to the files behind our misuse cases, claims and DFD flows. |
| Tool noise | Four tools are triaged against the same scope; only findings tied to our scenarios are reported, and each is confirmed by the reviewer who owns those files. |
| Tools miss logic bugs | Manual review is the primary method for authorization, integrity and configuration questions, guided by the CWE checklist. Tools supplement it. |
| Option versus default | The findings template records the CWE and whether the issue is in code or in default configuration, following the distinction we drew in the threat modeling gaps. |
| Unfamiliar code | Each reviewer covers the code behind the DFD they already built, and the threat modeling evidence links give them starting points. |
| Unreliable AI output | Every AI-assisted claim must cite a file and line or be marked unverified. |
| Moving target | All review is pinned to v1.8.1, and every finding uses a permalink to that tag. |

### Manual code review findings

#### Log ingestion and agent login (DFD-1)

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|

#### Decisions and bouncer/machine authentication (DFD-2)

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|

#### Hub content and cloud services (DFD-3)

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|

### Automated scanning findings

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|
## Part 2: Key Findings and Contributions

### Summary of findings

Our manual review produced 13 findings (CR-D1-01 to CR-D1-05 and CR-D3-01 to CR-D3-08), and automated scanning produced 7 more (AS-01 to AS-07). We also re-confirmed the ban-deletion gap from our threat model directly in the v1.8.1 code. The table below groups the significant findings by weakness and rates each one for our hypothetical operational environment.

**Our hypothetical deployment.** As in our proposal, we assume an enterprise network: one central Local API (LAPI), agents and bouncers on separate hosts on the internal network, the packaged daily Hub update timer left on, and the instance enrolled in the CrowdSec Console and sharing with the Central API (CAPI). We rate risk by how easily an attacker in that setting could exploit the weakness and what they would gain.

| Rank | Finding | CWE | Where (v1.8.1) | Risk in our deployment | Why |
|---|---|---|---|---|---|
| 1 | Any approved machine can delete every ban (CR-D2-01, threat model D1-09) | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) Missing Authorization | [`decisions.go` L101](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/controllers/v1/decisions.go#L101) and [L134](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/controllers/v1/decisions.go#L134), versus the `trusted_ips` check on alert deletion at [`alerts.go` L354](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/controllers/v1/alerts.go#L354) and [L382](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/controllers/v1/alerts.go#L382) | **High** | With many agent hosts, one stolen agent credential is likely over time. That single credential can remove every ban, including those protecting the company, from any address. |
| 2 | Detection content is trusted without a signature: the Hub index is unsigned, data files are never hash-checked, and failed checks are hidden (CR-D3-01 to CR-D3-05) | [CWE-345](https://cwe.mitre.org/data/definitions/345.html), [CWE-494](https://cwe.mitre.org/data/definitions/494.html), [CWE-354](https://cwe.mitre.org/data/definitions/354.html), [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | `pkg/cwhub/`, `pkg/hubops/download.go`, `build/debian/hubupdate.sh` | **Medium** (high impact) | It needs control of the Hub CDN, a data-file host or the TLS path, which is unlikely. But the daily timer would push bad content to every host with no review, so the impact reaches the whole deployment. |
| 3 | Console commands and community blocklists are trusted on TLS alone (CR-D3-06, CR-D3-07) | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | [`apic.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L610), [`papi.go`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi.go#L129-L158) | **Medium** | A compromised Console account or CAPI could add bans or delete local ones. Our deployment is enrolled, so this path is live. |
| 4 | Servers with no timeouts: the LAPI, AppSec and Kubernetes audit listeners (AS-01, AS-02, CR-D1-03) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) Uncontrolled Resource Consumption | [`apiserver.go` L338](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apiserver.go#L338) | **Medium** | Anyone on the internal network can tie up the LAPI with slow connections, without logging in. Bouncers then stop receiving new decisions. |
| 5 | No limit on login attempts (CR-D1-04) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | [`jwt.go` L125–172](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/middlewares/v1/jwt.go#L125-L172) | **Medium** | Password guessing against machine accounts is unlimited. Success leads directly to finding #1. |
| 6 | Syslog and Kubernetes audit inputs accept logs from any sender (CR-D1-01, CR-D1-02) | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | `pkg/acquisition/modules/syslog/`, `pkg/acquisition/modules/kubernetesaudit/` | **Medium** | An internal host that can reach the listener can send forged logs that trigger bans against innocent addresses (MC-1.1). |
| 7 | Vulnerable dependencies the code actually reaches, including a crash in the compression library (AS-05, govulncheck) | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) Dependency on Vulnerable Third-Party Component | [`clone.go` L26](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiclient/clone.go#L26) and the [govulncheck report](tool-output/govulncheck.txt) | **Medium** | Most are fixed by rebuilding with patched versions, which is easy for us but only if someone tracks it. |
| 8 | Splunk notification plugin turns off TLS certificate checking (AS-04) | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) Improper Certificate Validation | [`notification-splunk/main.go` L116](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/notification-splunk/main.go#L116) | **Medium** if Splunk is used | An enterprise is likely to forward alerts to a SIEM, and the setting can't be turned back on. |
| 9 | Go's profiler is reachable on the metrics port (AS-03) | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information | [`main.go` L7](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec/main.go#L7), [`metrics.go` L94](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec/metrics.go#L94) | **Low** (Medium if the metrics port is opened for monitoring) | Monitoring tools often need the metrics port opened, which would also expose memory dumps. |
| 10 | Smaller issues: operator-chosen bouncer keys hashed without salt (AS-06), Console deletions logged without the user (CR-D3-08), possible log injection (AS-07), IPv6 sender addresses cut short (CR-D1-05) | [CWE-916](https://cwe.mitre.org/data/definitions/916.html), [CWE-778](https://cwe.mitre.org/data/definitions/778.html), [CWE-117](https://cwe.mitre.org/data/definitions/117.html), [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | See each finding above | **Low** | Each one makes another attack easier to hide or harder to trace, but none gives an attacker control on its own. |

**How our CWE checklist turned out**

| Checklist CWE | Result |
|---|---|
| CWE-862 Missing Authorization | Found: ban deletion (rank 1) |
| CWE-307 Excessive Authentication Attempts | Found: CR-D1-04 |
| CWE-319 Cleartext Transmission | Covered by the DFD-2 review |
| CWE-299 Certificate Revocation | Covered by the DFD-2 review |
| CWE-494 Download Without Integrity Check | Found: CR-D3-02 |
| CWE-345 Data Authenticity | Found: CR-D1-01, CR-D1-02, CR-D3-01, CR-D3-06, CR-D3-07 |
| CWE-778 Insufficient Logging | Found: CR-D3-04, CR-D3-08 |
| CWE-409 / CWE-400 Resource Consumption | Partly held: request bodies are capped after decompression. Found: missing timeouts (AS-01, AS-02, CR-D1-03) |
| CWE-250 Unnecessary Privileges | No new code finding; the root service account remains a threat model gap (D3-19) |
| CWE-1333 Regular Expression Complexity | Ruled out: the Grok library uses Go's RE2 engine, which can't backtrack catastrophically |

The review also found weaknesses outside the checklist: CWE-20, CWE-354, CWE-200, CWE-295, CWE-1395, CWE-916 and CWE-117.

**What held up.** Request bodies are capped after decompression, item files are hash-checked against the index, data-file paths are protected against path traversal, the HTTP log input supports authentication and mTLS, and CAPI can only delete decisions that came from CAPI.

### Upstream contributions

We plan to contribute back to CrowdSec in the same three tracks set out in our [Security Documentation Review](../Security_Documentation_Review_1.md#contributing-back), adding what the code review found. None of these has been submitted yet. Before filing anything, we will check the issue trackers for existing reports.

| Track | What we will contribute | Based on |
|---|---|---|
| **1. Private disclosure first.** Email `security@crowdsec.net`, as [`SECURITY.md`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/SECURITY.md) asks, and wait for a response before publishing anything | The ban-deletion gap (CWE-862), unauthenticated per-message Console commands (CR-D3-07), and the Splunk plugin's disabled TLS checks (AS-04, also DR-14). These join the items already planned for private disclosure: DR-2, DR-3, DR-4 and DR-6 | This code review; Security Documentation Review |
| **2. Issues first, then pull requests.** Open an issue to agree on the fix with the maintainers | Signing the Hub index and adding hashes for data files (CR-D3-01, CR-D3-02); reporting a hash mismatch as an error and removing `--error` from `hubupdate.sh` (CR-D3-03, CR-D3-04); adding server timeouts (AS-01, AS-02); a login attempt limit (CR-D1-04); keeping pprof off the metrics port (AS-03). These join the issues already planned: DR-3, DR-6, DR-7, DR-15 and DR-18 | This code review; threat model gaps; Security Documentation Review |
| **3. Public pull requests.** Safe to make public right away | Upgrading the vulnerable dependencies govulncheck found (AS-05), since their advisories are already public; fixing IPv6 sender addresses (CR-D1-05); documentation pull requests to [`crowdsec-docs`](https://github.com/crowdsecurity/crowdsec-docs), including making TLS a required step in the multi-server setup guide, plus the documentation fixes already planned (DR-1, DR-2, DR-5, DR-8, DR-12, DR-13, DR-16) | This code review; threat model D1-05; Security Documentation Review |

### Team collaboration

Our task assignments, issues and pull requests for this assignment are in our repository: **[HapticLazier2/csci-8420-group-2](https://github.com/HapticLazier2/csci-8420-group-2)** · [Project Board](https://github.com/users/StevePhan412/projects/1) · [Issues](https://github.com/HapticLazier2/csci-8420-group-2/issues)

| Member | Responsibilities |
|---|---|
| Leonard Meredith | Lead: review strategy, CWE checklist, issues and board, Part 2, assembly and submission |
| Kowshik Chowdhury | Manual review of log ingestion and agent login (DFD-1) |
| Mujib Latifi | Manual review of decisions and bouncer/machine authentication (DFD-2) |
| Trung Phan | Manual review of Hub content and cloud services (DFD-3) |
| Hrudhay Rao Chepyala | Automated scanning with gosec, Semgrep, govulncheck and CodeQL, and triage of the results |

### Reflection
