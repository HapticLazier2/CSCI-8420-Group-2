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
| --- | --- | --- | --- | --- |
| Log ingestion and agent login (DFD-1) | UC-1: MC-1.1, MC-1.2, MC-1.3; UC-3: MC-3.3, MC-3.4 | C1, C3 | `pkg/acquisition/modules/` (file, syslog, http, kubernetesaudit), `pkg/parser/`, `pkg/apiserver/middlewares/v1/jwt.go`, `pkg/apiserver/middlewares/v1/body_limit.go` | Kowshik Chowdhury |
| Decisions and bouncer/machine authentication (DFD-2) | UC-3: MC-3.1, MC-3.2; UC-4: MC-4.2, MC-4.3 | C3, C4 | `pkg/apiserver/controllers/v1/decisions.go`, `pkg/apiserver/controllers/v1/alerts.go`, `pkg/apiserver/middlewares/v1/api_key.go`, `pkg/apiserver/middlewares/v1/tls_auth.go`, `pkg/database/bouncers.go`, `pkg/database/machines.go` | Mujib Latifi |
| Hub content and cloud services (DFD-3) | UC-4: MC-4.1; UC-5: MC-5.1, MC-5.2, MC-5.3, MC-5.4 | C4, C5 | `pkg/cwhub/`, `pkg/hubops/`, `pkg/apiserver/apic.go`, `pkg/apiserver/papi.go`, `pkg/apiserver/papi_cmd.go`, `build/debian/hubupdate.sh` | Trung Phan |
| Whole codebase (automated) | All | All | `./...` at v1.8.1, triaged down to the files above | Hrudhay Rao Chepyala |

Out of scope: bouncer implementations, which live in separate repositories; the AppSec rule engine internals; and cloud-side services (CAPI, Console, Hub CDN), which we can only observe through the client code.

#### CWE checklist

| CWE | Name | Why it matters for CrowdSec | Where to look | Related earlier finding |
| --- | --- | --- | --- | --- |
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
| --- | --- | --- | --- |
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
| --- | --- |
| Size | Scenario-based scope limits review to the files behind our misuse cases, claims and DFD flows. |
| Tool noise | Four tools are triaged against the same scope; only findings tied to our scenarios are reported, and each is confirmed by the reviewer who owns those files. |
| Tools miss logic bugs | Manual review is the primary method for authorization, integrity and configuration questions, guided by the CWE checklist. Tools supplement it. |
| Option versus default | The findings template records the CWE and whether the issue is in code or in default configuration, following the distinction we drew in the threat modeling gaps. |
| Unfamiliar code | Each reviewer covers the code behind the DFD they already built, and the threat modeling evidence links give them starting points. |
| Unreliable AI output | Every AI-assisted claim must cite a file and line or be marked unverified. |
| Moving target | All review is pinned to v1.8.1, and every finding uses a permalink to that tag. |

### Manual code review findings

#### Log ingestion and agent login (DFD-1)

The v1.8.1 review covered the file, syslog, HTTP and Kubernetes audit inputs in `pkg/acquisition/modules/`, log parsing in `pkg/parser/`, and machine login and request limits in `pkg/apiserver/middlewares/v1/jwt.go` and `body_limit.go`. For UC-1 and claim C1, the review followed incoming records from receipt to parsing to check sender identity, input validation (CWE-20), regex processing (CWE-1333), and decompression and resource limits (CWE-409 and CWE-400). The separate agent-login check covered repeated password attempts (CWE-307) and maps to C3.

CR-D1-01 and CR-D1-02 answer the assigned authentication question for syslog and Kubernetes audit. Both receivers accept records without verifying the sender themselves (CWE-345). CR-D1-03 through CR-D1-05 cover request handling, login attempts and source-address parsing.

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|
| CR-D1-01 | CWE-345 | [server/syslogserver.go L24–36](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/internal/server/syslogserver.go#L24-L36) · [server/syslogserver.go L50–68](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/internal/server/syslogserver.go#L50-L68) · [syslog/run.go L79–94](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/run.go#L79-L94) | Syslog lacks native sender authentication. The UDP receiver forwards the message with a peer address. An enterprise listener reachable from an untrusted host can therefore ingest records of unverified origin. A false alert depends on the installed parser and scenario. Restrict which senders can reach the listener. | Medium | Manual | Confirmed | UC-1 / MC-1.1 / C1 SC 1.1, 1.3 / D1-01 |
| CR-D1-02 | CWE-345 | [kubernetesaudit/config.go L104–118](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/config.go#L104-L118) · [kubernetesaudit/run.go L28–34](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L28-L34) · [kubernetesaudit/run.go L51–78](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L51-L78) · [kubernetesaudit/run.go L95–129](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L95-L129) | The Kubernetes audit webhook lacks native sender authentication. It registers the handler directly, accepts a POST, decodes the event list and forwards its items. Source attribution depends on restricting access to the authorized audit producer, for example through an authenticated gateway. | Medium | Manual | Confirmed | UC-1 / MC-1.1 / C1 SC 1.1, 1.3 / SR-1.3 / D1-01 |
| CR-D1-03 | CWE-400 | [kubernetesaudit/config.go L104–118](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/config.go#L104-L118) · [kubernetesaudit/run.go L63–85](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L63-L85) | Kubernetes audit sets a byte limit but no listener read deadline. A stalled request can occupy connection resources. The availability impact depends on concurrent traffic and any upstream timeouts. This confirms the Kubernetes portion of AS-02. | Medium | Manual + gosec G112 | Confirmed | MC-1.2 / C1 SC 1.2 / SR-1.4 / D1-02 |
| CR-D1-04 | CWE-307 | [controllers/controller.go L103–123](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/controllers/controller.go#L103-L123) · [v1/jwt.go L125–172](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L125-L172) · [v1/jwt.go L175–193](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L175-L193) | The v1 machine password login path has no built-in failed-attempt throttle. The route applies a body limit and the authenticator checks the account and password. Neither limits repeated attempts. A reachable LAPI therefore relies on external throttling to bound guessing and repeated password-check work. | Medium | Manual | Confirmed | DFD-1 agent login / C3 / D1-08 |
| CR-D1-05 | CWE-20 | [kubernetesaudit/run.go L103–105](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L103-L105) · [kubernetesaudit/run.go L116–129](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L116-L129) · [server/syslogserver.go L53–65](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/internal/server/syslogserver.go#L53-L65) | Peer attribution loses IPv6 address information. Both inputs split the endpoint string at a colon and keep its first part. A bracketed IPv6 endpoint contains colons inside the address, so different peers can receive the same incomplete source label. This affects ingestion metadata. The final alert IP depends on parser rules. Use address-aware host/port parsing. | Medium | Manual | Confirmed | MC-1.1 / C1 SC 1.3 / D1-18 |

##### How the findings were checked

The source links pin each observation to release commit `909b515`. For sender authentication and attribution, the review followed listener setup into the receive handler and checked what identity information reached the event. For resource limits, it traced where each reader or middleware measures bytes and where the listener sets deadlines. For login, it followed the route registration into the password check. The body-limit assessment includes a reading of the upstream test cases. This review did not execute those tests or measure behavior under load.

All five rows carry a Medium rating. For the two sender checks, exposure depends on who can reach the listener. For the timeout and login findings, upstream timeouts or throttling affect the impact. The IPv6 finding establishes loss of source information at ingestion. Its effect on an alert depends on the parser.

##### Controls, scope and residual risk

- **HTTP log input.** Configuration supports basic authentication, header checks and mTLS. The request handler invokes authorization before processing. It bounds both the incoming stream and the gzip reader. The read timeout depends on configuration. These checks support SC 1.1 and SC 1.2 under a properly configured policy. [http/config.go L103–126](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/config.go#L103-L126) · [http/config.go L185–203](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/config.go#L185-L203) · [http/run.go L27–47](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/run.go#L27-L47) · [http/run.go L61–108](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/run.go#L61-L108) · [http/run.go L154–174](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/run.go#L154-L174) · [http/run.go L219–221](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/run.go#L219-L221)
- **Kubernetes audit size and input validation.** The default cap is 10 MiB. The handler checks declared size and actual bytes read, then decodes JSON and returns on a decoding error. This path does not expand gzip. The cap supports D1-02 for request size; it does not establish continued detection under load. [kubernetesaudit/config.go L16–24](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/config.go#L16-L24) · [kubernetesaudit/config.go L45–53](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/config.go#L45-L53) · [kubernetesaudit/run.go L63–101](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L63-L101)
- **Syslog parse failures.** A returned parsing error causes the receive loop to log the failure and continue to the next message. This supports C1 rebuttal R 1.2.3 for this error path. [syslog/run.go L58–84](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/run.go#L58-L84)
- **File input and decompression.** Streaming records carry a file source. In one-shot mode the reader opens an operator-selected file, scans plain or gzip input line by line and returns on scanner errors. The scanner bounds an individual line. This function sets no cumulative expanded-byte budget for the whole file. Processing time therefore depends on the selected archive and access to the source file. No whole-agent outage was measured. [file/run.go L31–53](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L31-L53) · [file/run.go L329–360](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L329-L360) · [file/run.go L369–402](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L369-L402) · [file/run.go L412–433](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L412-L433)
- **Parser and regex checklist.** The configuration supplies the Grok pattern, and the runtime applies it to the selected input. An empty capture result fails that node. Captures and configured metadata assignments establish how a field was extracted; sender provenance remains a separate requirement. The pinned Grok library uses Go regexp or RE2. Classic catastrophic backtracking was ruled out on this matching path. Total processing cost across rules and events was not benchmarked. [parser/grok.go L38–62](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/parser/grok.go#L38-L62) · [parser/node.go L218–237](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/parser/node.go#L218-L237) · [parser/runtime.go L190–199](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/parser/runtime.go#L190-L199) · [go.mod L32](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/go.mod#L32) · [Grokky v0.2.2 compilation](https://github.com/crowdsecurity/grokky/blob/v0.2.2/grok.go#L120-L240)
- **LAPI body limits.** Decompression middleware is registered before the v1 route limits. The login route uses 2 MiB and protected v1 groups use 50 MiB. Existing upstream tests describe the expanded-body case. These are source and test-code observations; the tests were not run for this review. [controllers/controller.go L103–123](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/controllers/controller.go#L103-L123) · [controllers/controller.go L142–155](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/controllers/controller.go#L142-L155) · [v1/body_limit.go L10–23](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/body_limit.go#L10-L23) · [apiserver/body_limit_test.go L98–115](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/body_limit_test.go#L98-L115)
- **MC-1.3 coverage.** The parser exposes event metadata for downstream detection. Whether low-rate events across several IPs are correlated depends on the installed scenario, its grouping key and time window. SR-1.5 remains unverified for the hypothetical deployment. [parser/runtime.go L190–199](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/parser/runtime.go#L190-L199)

##### Automated results in the assigned files

The team ran gosec, Semgrep (Go and secrets rulesets), CodeQL (Go security-and-quality suite) and govulncheck in one GitHub Actions workflow against v1.8.1. The team recorded the scanned commit and tool versions in [tool-versions.txt](tool-output/tool-versions.txt). The [project-wide scan summary](#how-we-ran-the-scan) gives the complete run totals.

The DFD-1 table uses the team's existing raw reports. It groups alerts by rule using the primary alert location in the assigned files, then compares each group with the linked release code. Counts are scanner alerts and can include repeated locations. Each row links its raw report and explains the status. The dependency call paths from govulncheck appear below the table. AS identifiers refer to the project-wide findings.

| Raw report | Rule | Alerts | Release evidence | Status | Reason |
|---|---|---:|---|---|---|
| [gosec.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/gosec.sarif) | G402 | 1 | [http/config.go L173](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/config.go#L173) | False positive | The flagged value is configurable and defaults to false. The mTLS server explicitly requests and verifies client certificates. |
| [gosec.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/gosec.sarif) | G108 | 1 | [parser/stage.go L14](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/parser/stage.go#L14) | Confirmed | The parser imports pprof for its side effect. The metrics listener serves the default mux. This corroborates AS-03 when that listener is reachable. [crowdsec/metrics.go L94](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/cmd/crowdsec/metrics.go#L94) |
| [gosec.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/gosec.sarif) | G304 | 2 | [file/run.go L374](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L374), [file/run.go L211](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/file/run.go#L211) | False positive | Both opens use file-acquisition paths selected through operator configuration. This assessment assumes trusted configuration and host permissions. |
| [gosec.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/gosec.sarif) | G112 | 1 | [kubernetesaudit/config.go L108](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/config.go#L108) | Confirmed | See CR-D1-03 and AS-02. |
| [gosec.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/gosec.sarif) | G104 | 1 | [server/syslogserver.go L45](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/syslog/internal/server/syslogserver.go#L45) | False positive | The ignored close result occurs during shutdown. It does not affect acceptance or authentication of a live message. |
| [codeql-go.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/codeql-go.sarif) | go/log-injection | 13 | [v1/jwt.go L215](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L215), [v1/jwt.go L226](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L226), [http/run.go L82](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/run.go#L82), [kubernetesaudit/run.go L93](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L93), [kubernetesaudit/run.go L116](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/kubernetesaudit/run.go#L116), [v1/jwt.go L74](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L74), [v1/jwt.go L83](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L83), [v1/jwt.go L151](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L151), [v1/jwt.go L156](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L156), [v1/jwt.go L199](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L199), [v1/jwt.go L209](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L209), [v1/jwt.go L231](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/apiserver/middlewares/v1/jwt.go#L231) | Needs review | The listed sites log request-derived or stored fields. JWT includes post-authentication branches, and the datasource sites use trace logging. The scan establishes data flow. Whether the deployed formatter and SIEM allow forged records needs verification. |
| [semgrep.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/semgrep.sarif) | go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion | 1 | [http/config.go L172](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/config.go#L172) | Needs review | The TLS configuration omits an explicit minimum. Confirm the effective protocol policy for the deployed Go runtime and enterprise baseline. |
| [semgrep.sarif](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/semgrep.sarif) | generic.secrets.security.detected-private-key.detected-private-key | 2 | [testdata/client.key L1](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/testdata/client.key#L1), [testdata/server.key L1](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/testdata/server.key#L1) | False positive | The keys are HTTP acquisition test fixtures loaded by the test suite. [http/http_test.go L718–725](https://github.com/crowdsecurity/crowdsec/blob/909b5157986a2b2c2163300fdaef5ed01289f7d2/pkg/acquisition/modules/http/http_test.go#L718-L725) |

The [govulncheck.txt](https://github.com/HapticLazier2/CSCI-8420-Group-2/blob/8d376efec362620f63c15891f69586c7b8c05497/code-review/tool-output/govulncheck.txt) report includes example call paths through these packages for GO-2026-6859, GO-2026-6617, GO-2026-6613, GO-2026-6612, GO-2026-6611, GO-2026-6603, GO-2026-6600, GO-2026-6599, GO-2026-6091, GO-2026-6089, GO-2026-4982, GO-2026-4980, GO-2026-4971, GO-2026-4865. These are scanner-confirmed dependency reachability results. Operational impact for the enterprise deployment needs review.

#### Decisions and bouncer/machine authentication (DFD-2)

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|

#### Hub content and cloud services (DFD-3)

Reviewed against CWE-494, CWE-345, CWE-354 and CWE-778 in `pkg/cwhub/`, `pkg/hubops/`, `pkg/apiserver/apic.go`, `pkg/apiserver/papi.go`, `pkg/apiserver/papi_cmd.go` and `build/debian/hubupdate.sh`. CR-D3-01 to CR-D3-04 confirm the three checks assigned to this area; CR-D3-05 to CR-D3-08 are further findings in the same files under the same CWEs.

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CR-D3-01 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | [`pkg/cwhub/download.go` L68–78](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/download.go#L68-L78)<br>[`pkg/cwhub/hub.go` L71–79](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/hub.go#L71-L79)<br>[`pkg/cwhub/item.go` L445–453](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/item.go#L445-L453)<br>[`pkg/cwhub/fetch.go` L67](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/fetch.go#L67) | **The Hub index is not signed, and item hashes come from that same index.** `FetchIndex` downloads `.index.json` with no `VerifyHash`, and `parseIndex` unmarshals it as it is. There is no signature-verification code in `pkg/cwhub` or `pkg/hubops`. Each item's expected hash is the digest for its version in the index (`latestHash`), which `FetchContentTo` passes to `VerifyHash` (`fetch.go` L67, [`download.go` L103](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/download.go#L103)). Whoever controls the index therefore controls each item's content, path and expected hash. In embedded mode the content and its digest sit in the same index entry ([`fetch.go` L73–74](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/fetch.go#L73-L74)). Trust rests only on HTTPS to `cdn-hub.crowdsec.net` ([`pkg/csconfig/cscli.go` L21](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/csconfig/cscli.go#L21)), and the daily timer that the deb and rpm packages enable applies upgrades to installed, untainted items without confirmation ([`build/debian/hubupdate.sh` L7–11](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/build/debian/hubupdate.sh#L7-L11)). | Medium | Manual | Confirmed | MC-4.1 · C4 (E1) · D3-S1 |
| CR-D3-02 | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | [`pkg/hubops/download.go` L101–161](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L101-L161)<br>[`pkg/enrichment/dataprovider.go` L7–16](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/enrichment/dataprovider.go#L7-L16) | **Data files are not hash-checked.** `downloadDataSet` reads each item's `data:` section into `DataProvider` entries, which have no hash field, so the Hub has nowhere to publish an expected checksum. The downloader chain (L135–149) has no `VerifyHash`, unlike the chain for item YAMLs; `CompareContent` only avoids rewriting an unchanged file. The URL check (L123–127) only requires a scheme, so `http://` is accepted. Whoever controls a `source_url` host, or a man-in-the-middle on an `http://` URL, can swap the regex, IP or string lists that parsers and scenarios use, causing missed detections, false-positive bans or ReDoS (`type: regex`). Install and upgrade (L194) and the data refresh in `cscli hub upgrade` ([`pkg/hubops/datarefresh.go` L21](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/datarefresh.go#L21)) all use this function. | Medium | Manual | Confirmed | MC-4.1 · C4 (E1) · D3-S4 |
| CR-D3-03 | [CWE-354](https://cwe.mitre.org/data/definitions/354.html) | [`pkg/cwhub/download.go` L106–115](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/download.go#L106-L115)<br>[`pkg/hubops/download.go` L174–184](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L174-L184)<br>[`pkg/cwhub/download_test.go` L149–158](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/download_test.go#L149-L158) | **A hash mismatch is logged as a warning, and the download is reported as a success.** The downloader returns `HashMismatchError` before the rename, so the old file survives ([go-cs-lib v0.0.25 `downloader/download.go` L530–535](https://github.com/crowdsecurity/go-cs-lib/blob/v0.0.25/downloader/download.go#L530-L535)). `FetchContent` then logs the error with `Warnf` and returns `nil`. `DownloadCommand.Run` sees no error, marks the item up to date and untainted (in memory only) and goes on, and `cscli` exits 0. The unit test asserts this behaviour. A persistent mismatch can hold back an item's update indefinitely, and the warning blames an outdated index, which steers operators away from suspecting tampering. The script that hides this warning is CR-D3-04. | Medium | Manual | Confirmed for installed items in default mode (see notes) | MC-4.1 · C4 · D3-S3 |
| CR-D3-04 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | [`build/debian/hubupdate.sh` L7–11](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/build/debian/hubupdate.sh#L7-L11)<br>[`cmd/crowdsec-cli/main.go` L68–69](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec-cli/main.go#L68-L69), [L129](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec-cli/main.go#L129)<br>[`pkg/hubops/download.go` L166](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L166) | **The update script hides the mismatch warning.** `hubupdate.sh` runs `cscli --error`, which sets the log level to error, so the CR-D3-03 warning is never printed. `cscli` prints `downloading <item>` before the fetch, so a failed item still makes `$upgraded` non-empty and the script reloads CrowdSec as if an upgrade had happened. The captured output is never logged. The result is a successful unit and a routine reload. | Low | Manual | Confirmed in code; script not run | MC-4.1 · C4 · D3-S3 |
| CR-D3-05 | [CWE-354](https://cwe.mitre.org/data/definitions/354.html) | [`pkg/cwhub/fetch.go` L39–57](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/fetch.go#L39-L57)<br>[`pkg/cwhub/sync.go` L597–607](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/sync.go#L597-L607)<br>[`pkg/hubops/download.go` L47–49](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L47-L49) | **In embedded mode, the file is written before its hash is checked.** With `cscli hub update --with-content`, which the Docker start script uses ([`build/docker/docker_start.sh` L60](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/build/docker/docker_start.sh#L60)), `writeEmbeddedContentTo` truncates and writes the destination file, then checks the hash, and does not restore the file on a mismatch. The error is visible, but the unverified file stays in place. If the item is installed, its symlink points to that file, so a later reload can load it. The next sync marks the item tainted unless its hash matches another known version, and upgrades then skip it without `--force`, again with only a warning. | Medium | Manual | Confirmed | MC-4.1 · C4 · D3-S4 |
| CR-D3-06 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | [`pkg/apiserver/apic.go` L610](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L610)<br>[`pkg/apiserver/apic.go` L971](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L971)<br>[`pkg/apiclient/decisions_service.go` L233–246](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiclient/decisions_service.go#L233-L246) | **Community blocklist decisions are trusted on the strength of TLS alone.** Neither the CAPI decision stream (L610) nor the blocklist files it links to (L971) carry a signature or hash. Blocklist files are plain text, and every line becomes a decision. The only filter before the decisions are stored is the local allowlist (L651, L996). | Medium | Manual | Confirmed | MC-5.3 · C5 (C5.3) · D3-S1 |
| CR-D3-07 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | [`pkg/apiserver/papi.go` L129–158](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi.go#L129-L158)<br>[`pkg/apiserver/papi_cmd.go` L38–64](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi_cmd.go#L38-L64) | **Console commands received over the Polling API (PAPI) are not authenticated per message.** `handleEvent` unmarshals each message, checks only that a header and source user are present, and runs the command. PAPI starts automatically once the instance is enrolled in the Console ([`pkg/apiserver/apiserver.go` L212–217](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apiserver.go#L212-L217)); the `console_management` option is deprecated and has no effect. A `decision delete` command expires decisions by UUID with no origin filter, so a forged or compromised message can remove local bans as well. CAPI stream deletions, by contrast, are limited to CAPI-origin decisions ([`apic.go` L456–459](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L456-L459)). Trust rests on TLS and the CAPI login token. | Medium | Manual | Confirmed | MC-5.3 · C5 (C5.4) · D3-S1 |
| CR-D3-08 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) | [`pkg/apiserver/papi_cmd.go` L56](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi_cmd.go#L56), [L69](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi_cmd.go#L69)<br>[`pkg/apiserver/papi.go` L131](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi.go#L131) | **Decisions deleted through PAPI are logged without the Console user who issued the command.** The message must name a source user ([`papi.go` L142–144](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi.go#L142-L144)), but `DecisionCmd` logs only the UUIDs, origin and value. The full message, including the user, is logged only at debug level. Decisions added through PAPI record the user only when the alert has no decisions ([`papi_cmd.go` L156–160](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/papi_cmd.go#L156-L160)). | Low | Manual | Confirmed | C4 (SC2) · SR-4.3 · D3-S3 |

- **How these were checked.** All line references were traced at the v1.8.1 tag (commit `909b515`). The existing `TestFetchIndex` and `TestFetchContent` tests pass. We did not run `hubupdate.sh` or an end-to-end tampering scenario, so CR-D3-03 to CR-D3-05 rest on code reading and the existing unit test.
- **Severity.** CR-D3-01, CR-D3-02, CR-D3-06 and CR-D3-07 need control of the Hub CDN, CAPI, the Console, a data-file host or the publishing pipeline, or a broken TLS connection. That is more than the network access our High rating assumes, so we rated them Medium, although a successful attack would reach every install that updates automatically. CR-D3-04 and CR-D3-08 are Low because on their own they change nothing; they hide other events.
- **When a hash mismatch is caught.**

  | Case | Result |
  | --- | --- |
  | Installed item, default (non-embedded) mode | Warning only, `cscli` exits 0, old file kept (CR-D3-03) |
  | New item or dependency with no file on disk | `os.Open` fails ([`pkg/hubops/download.go` L187–190](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L187-L190)), so `cscli` errors and `set -e` stops the script |
  | Embedded content (`--with-content`) | Hard error, but the unverified file is left in place (CR-D3-05) |

- **Correction to an earlier report.** Our requirements report placed the data-file download code in `pkg/cwhub/download.go`; it is in `pkg/hubops/download.go` (CR-D3-02).
- **Controls that held up.** Item YAMLs are hash-checked against the index ([`pkg/cwhub/download.go` L103](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/cwhub/download.go#L103)), which catches corruption, skew between index and item, and tampering with a single item. Data-file paths go through `cwhub.SafePath` ([`pkg/hubops/download.go` L130](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/hubops/download.go#L130)), which blocks path traversal. CAPI stream deletions only expire CAPI-origin decisions ([`pkg/apiserver/apic.go` L449–476](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L449-L476)).

### Automated scanning findings

#### How we ran the scan

We ran all four tools against v1.8.1 in a single GitHub Actions workflow and recorded each
version. gosec returned 220 results. Semgrep 1.188.0, using the golang and secrets rulesets,
returned 20. govulncheck v1.10.0 flagged 44 vulnerabilities that the code actually reaches.
CodeQL 2.27.6 returned 65.

Raw output is in [`code-review/tool-output/`](tool-output/), one file per tool, plus
`tool-versions.txt` recording the scanned commit and every version. The scanned tree is
v1.8.1 plus the workflow file itself; no Go source differs from the release tag.

| Tool | Version | Results | Raw output |
|---|---|---|---|
| gosec | dev (built from `@latest`, 3 Dec 2026) | 220 | [`gosec.sarif`](tool-output/gosec.sarif) |
| Semgrep (`p/golang`, `p/secrets`) | 1.188.0 | 20 | [`semgrep.sarif`](tool-output/semgrep.sarif) |
| govulncheck | v1.10.0 (Go 1.26.1) | 44 reachable | [`govulncheck.txt`](tool-output/govulncheck.txt) |
| CodeQL (`security-and-quality`, Go) | 2.27.6 | 65 | [`codeql-go.sarif`](tool-output/codeql-go.sarif) |

#### What held up: seven confirmed findings

| ID | CWE | File & line (v1.8.1 permalink) | Finding | Severity | Source (manual / tool) | Status | Related MC / claim / threat |
|---|---|---|---|---|---|---|---|
| AS-01 | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | [`pkg/apiserver/apiserver.go#L338`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apiserver.go#L338) | The Local API server doesn't set any header, read or idle timeouts. An attacker who isn't logged in can open connections and send headers very slowly to tie them up. Eventually the server stops responding to the agents and bouncers that rely on it | Medium | gosec G112 | Confirmed | DFD-1 #10 and #21; the missing rate limiting |
| AS-02 | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | [`appsec/config.go#L227`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/acquisition/modules/appsec/config.go#L227), [`kubernetesaudit/config.go#L108`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/acquisition/modules/kubernetesaudit/config.go#L108) | The AppSec and Kubernetes audit listeners have the same missing timeouts. The Kubernetes listener also has no authentication, so one port has both problems | Medium | gosec G112 | Confirmed | D1-01, D1-02 |
| AS-03 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | [`cmd/crowdsec/main.go#L7`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec/main.go#L7) with [`cmd/crowdsec/metrics.go#L94`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec/metrics.go#L94) | Go's pprof profiler registers itself on the default HTTP router, and the Prometheus metrics server serves that same router. So `/debug/pprof` is reachable anywhere metrics are. Anyone who can reach it can pull heap dumps and goroutine dumps and run the CPU profiler as often as they like | Low, or Medium if `listen_addr` is opened up | gosec G108 | Confirmed | D1-12, D3-19 |
| AS-04 | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) | [`cmd/notification-splunk/main.go#L116`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/notification-splunk/main.go#L116) | The Splunk plugin hard-codes `InsecureSkipVerify: true`, which turns off TLS certificate checking. There's no setting to turn it back on | Medium | gosec G402, Semgrep, CodeQL | Confirmed | D3-12; extends checklist CWE-319 |
| AS-05 | [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html) | [`pkg/apiclient/clone.go#L26`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiclient/clone.go#L26) | The `klauspost/compress` library at v1.19.1 crashes (panics) on malformed compressed data (GO-2026-6865). The API client can hit this when it reads a compressed response. v1.20.2 fixes it | Medium | govulncheck | Confirmed | D2-09, D3-20 |
| AS-06 | [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | [`api_key.go#L78-L84`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/middlewares/v1/api_key.go#L78-L84) with [`clibouncer/add.go#L22`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/crowdsec-cli/clibouncer/add.go#L22) | Bouncer keys are hashed with SHA-512 and no salt. That's fine for keys the system generates. But the `--key` option lets an operator choose their own key, and a weak one becomes easy to crack | Low | CodeQL `go/weak-sensitive-data-hashing` | Confirmed | **Corrects threat model D2-02** |
| AS-07 | [CWE-117](https://cwe.mitre.org/data/definitions/117.html) | 50 sites across 20 files, for example [`api_key.go#L116`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/middlewares/v1/api_key.go#L116), [`jwt.go#L215`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/middlewares/v1/jwt.go#L215), [`appsec/request.go#L368`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/appsec/request.go#L368) | CodeQL flagged 50 places where untrusted input can end up in the logs (log injection). This matters more than usual for CrowdSec, because its logs are fed into SIEMs and into other CrowdSec instances | Low | CodeQL `go/log-injection` | Needs review | D1-12 |

#### Dependency vulnerabilities

Of the 44 reachable issues, 35 are in the Go standard library and come from pinning
`go1.26.1`. Rebuilding with a patched Go release fixes all of them. The other 9 are in
third-party libraries. Two of those have no fix, because both are in the old v4 line of the
`pgx` database driver.

| ID | Module | Found | Fixed in | Reached from |
|---|---|---|---|---|
| GO-2026-6865 | `github.com/klauspost/compress` | v1.19.1 | v1.20.2 | `pkg/apiclient/clone.go` (AS-05) |
| GO-2026-6800, GO-2026-6795 | `github.com/getkin/kin-openapi` | v0.147.0 | v0.149.0 / v0.148.0 | `pkg/appsec/api_validation/`, which validates attacker-facing requests |
| GO-2026-6443, GO-2026-6348 | `google.golang.org/grpc` | v1.83.0 | v1.83.2 / v1.83.1 | plugin broker |
| GO-2026-6974 | `go.opentelemetry.io/otel/trace` | v1.44.0 | v1.47.0 | VictoriaLogs acquisition |
| GO-2026-5004 | `github.com/jackc/pgx/v4` | v4.18.3 | none | database layer |
| GO-2026-4518 | `github.com/jackc/pgproto3/v2` | v2.3.3 | none | database layer |

#### False positives

Most of the raw results turned out not to be real problems. We wrote down why we dismissed
each group.

| Rule | Count | Why we dismissed it |
|---|---|---|
| gosec G104 (unhandled errors) | 68 | Logging calls and deferred `Close()`. A style issue, not a security one |
| gosec G304 (file inclusion via variable) | 47 | The paths come from configuration an operator writes, not from request data |
| gosec G115 (integer overflow) | 35 | Counter and metric conversions where the input is already bounded |
| gosec G402 (3 of 4) | 3 | `InsecureSkipVerify` is tied to a setting that defaults to off, in [`notification-http#L83`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/cmd/notification-http/main.go#L83), `http/config.go#L173` and `kafka/config.go#L104`. Only the Splunk plugin hard-codes it, which is AS-04 |
| gosec G101 (hard-coded credentials) | 3 | Header *names*, not secrets: `APIKeyHeader = "X-Api-Key"` and `APIKeyHeaderName = "X-Crowdsec-Appsec-Api-Key"`, plus a test fixture named `this_is_a_bad_password` |
| gosec G404 / Semgrep `math_random` | 2 | [`apic.go#L80`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/apiserver/apic.go#L80) adds jitter to a timer, and `dynamic_module.go#L236` picks one obfuscation variant. Neither generates a token or a secret |
| Semgrep `detected-private-key` | 3 | Test fixtures under `testdata/` for the HTTP and Kafka acquisition tests |
| CodeQL `go/allocation-size-overflow` | 1 | [`challenge/crypto.go#L149`](https://github.com/crowdsecurity/crowdsec/blob/v1.8.1/pkg/appsec/challenge/crypto.go#L149) sizes a slice from three lengths that can't realistically overflow, and the nonce beside it correctly uses `crypto/rand` |
| CodeQL `go/unhandled-writable-file-close`, `go/missing-error-check` | 12 | Deferred closes and unchecked returns on local file writes. Same class as G104 |
| gosec G117 (marshaled `Password` field) | 4 | Working as intended, since these write the credential files. They do confirm D1-03: the agent keeps its password in plaintext on disk |

#### What we took away from this

The four tools barely flagged the same things. Semgrep contributed one confirmed finding out
of 20, gosec four out of 220, govulncheck a kind of finding no pattern-matching tool can
produce, and CodeQL the two that needed data followed across functions.

No single tool could have confirmed AS-03, because seeing the problem meant reading two files
together and connecting them: one file imports the profiler, a different file three
directories away passes `nil` as the handler. The tool pointed at a line; reading decided
whether it mattered.

AS-04 was the opposite case. gosec, Semgrep and CodeQL all flagged it on their own, and we
found it again in the manual review. Using several tools, and checking them by hand, is what
made the difference.

AS-06 is the one that corrected us. Our threat model recorded the unsalted SHA-512 hashing of
bouncer keys as acceptable for long random keys. CodeQL flagged it anyway, and following the
call chain to `cscli bouncers add` showed why: the `--key` option lets an operator supply
their own key, and that path makes a fast unsalted hash a real weakness. The earlier
assessment was right about the default and wrong about the feature, so we corrected D2-02
rather than leave the two documents disagreeing.

## Part 2: Key Findings and Contributions

### Summary of findings

### Upstream contributions

### Team collaboration

### Reflection

Trung Phan
This assignment taught me three things. The first was Go. It was my first time working with the language, and I found it fascinating. Its syntax felt close to C, so I picked up the basics quickly. The biggest adjustment was that Go has no classes; it builds programs from structs and interfaces instead, and it returns errors as values rather than throwing exceptions.

The second was how CrowdSec works inside, especially how the Hub, LAPI and CAPI connect. Tracing a Hub update from the index download to the item files and their data files showed me where each step trusts the one before it. For example, item hashes are checked against an index that is itself unsigned, and data files are not checked at all.

The third was reviewing code from a system perspective. Instead of reading files one by one, I followed each data flow from my DFD and asked what could go wrong at every step. That is how I found that a hash mismatch only produces a warning, and that the update script hides even that warning. Each line of code looked fine on its own; the weakness only showed when I followed the whole process.

The most useful skill I gained was analyzing every step of a process for vulnerabilities. I used to think that writing correct code would leave no vulnerabilities, but deciding what counts as secure code is harder than I expected. Code can work exactly as intended and still be unsafe, for example by trusting a download because it arrived over HTTPS. You need a framework, such as the CWE checklist we used, and reference to best-practice standards to judge it consistently.
