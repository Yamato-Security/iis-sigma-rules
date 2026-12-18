# IIS Sigma Rules

Sigma rules for detecting attacks in IIS W3C access logs and HTTP.sys error (HTTPERR) logs. [Kumade](https://github.com/Yamato-Security/kumade) (`sigma-scan`) and [Juntei](https://github.com/Yamato-Security/juntei) (`parse-file iis --sigma` and `auto-parse --sigma`) compile these rules into their programs, so a scan needs no rule files and no Internet connection. Both run them with Yamato Security's [sigma-rust](https://github.com/Yamato-Security/sigma-rust), which also evaluates Sigma correlation rules.

## What the rules detect

- **Exploits for IIS and ASP.NET:** NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705), the CVE-2026-105519 path and query confusion, IIS short-name scans and known web shells.
- **Common web attacks:** SQL injection (including SQL Server procedures such as `xp_cmdshell`), cross-site scripting, OS command injection (including commands sent to a web shell), path traversal or file inclusion and server-side request forgery. These rules check the decoded URI, so percent-encoded, double-encoded and `%u`-encoded payloads match. They leave out 404 responses, which did not reach an existing page.
- **Files and uploads:** sensitive files that IIS served (configuration, secrets, keys, source code, databases, backups and version control folders), forced browsing attempts for such paths and for the admin pages of other platforms, scripts requested from upload folders and WebDAV uploads of scripts or moves of files.
- **Scanners:** the user agents of scanners and attack tools.
- **Password guessing:** at least 20 failed IIS Basic or Windows logons from one client within 5 minutes.

IIS logs only the request line, the status and the fields the site's logging configuration selects. Payloads in a POST body, a cookie or most headers are not visible. An alert can show a probe or a failed attempt, so check the status, the response size and evidence on the server before concluding that an attack succeeded.

## Fields

The rules use the W3C field names in lower case, with typed numbers for `sc-status`, `sc-substatus`, `sc-win32-status`, `s-port`, `c-port` and `time-taken`. `cs(User-Agent)` becomes `cs-user-agent` and `cs(Referer)` becomes `cs-referer`. A `-` in a declared field is a Sigma `null`, and a field that `#Fields:` omits is absent. A keyword list without a field searches the raw W3C row.

Several rules also read fields that the Kumade and Juntei IIS scanner derives. Other Sigma backends do not provide them.

| Field | Meaning |
|---|---|
| `IISLogType` | `IIS` for a site access record and `HTTPERR` for an HTTP.sys error |
| `IISRawRequest` | The raw W3C row |
| `c-uri` | `cs-uri-stem` and `cs-uri-query` joined with `?` (HTTPERR: the logged `cs-uri`) |
| `IISDecodedURI` | `c-uri` with percent, double and `%u` encodings decoded and `+` as a space |
| `IISDecodedPath` | The decoded stem |
| `IISCanonicalPath` | The decoded stem in lower case without cookieless tokens, `;` parameters, `::$DATA`, trailing dots and spaces or repeated slashes, with backslashes as slashes |
| `IISRecoveredPath`, `IISAnsiControlPath` | Alternative readings of a stem that was converted between Windows-1252 and UTF-8 or that contains the ANSI byte 0x85 |
| `IISUsernameDash` | True when a declared `cs-username` contains `-` |
| `IISLogScope` | The server and site a request belongs to, for grouping in correlations |

## Sources and licenses

The rule IDs, authors and source links appear in the alert output. Yamato Security's own rules in `rules/yamato` use the [Detection Rule License 1.1](LICENSE.md). The other rules keep their licenses, included in [`licenses`](licenses).

| Source | Included | Adaptation |
|---|---:|---|
| [SigmaHQ generic webserver directory](https://github.com/SigmaHQ/sigma/tree/97a340da810a1dc0a0f937caf462c912a9923528/rules/web/webserver_generic) | 13 | Original YAML, Detection Rule License 1.1. Fieldless keyword lists search the raw W3C row by substring. Named selectors retain their original modifiers. |
| [NemesIIS detection kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/blob/c3092750cd02a2e7207a2312aff2008522d62ddf/detections/siem-edr/sigma-nemesiis-exploit.yml) | 1 | Apache 2.0. Adapted the URI rule. Limit punctuation indicators to the path, quote a YAML metadata scalar, and set severity to medium for a single indicator. The original rule flagged ordinary typographic quotes in two benign queries. The kit's other two rules require Windows event telemetry. |
| [IIS2Bleed rules in the same kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/blob/88268efe13fc3190a711c7ef5cc1c6c15e90278f/detections/siem-edr/sigma-iis2bleed.yml) | 2 | Apache 2.0. Included the rule for a 206 reply with Win32 status 998 unchanged. Adapted the rule for a request to the 8.3 short name of a config file to match regardless of case: Windows writes short names in upper case, and the original lower-case pattern did not match `WEB~1.CON`. The adapted rule has a new ID and references the original. The kit's bugcheck rule requires Windows event telemetry. |
| [Yamato Security IIS2Bleed correlation](https://github.com/Yamato-Security/iis-sigma-rules/blob/main/rules/yamato/iis2bleed_staging_then_partial_content.yml) | 1 correlation, 2 base rules | Written for Kumade and Juntei from the detection logic published by [Equixly](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) and on [iis2bleed.com](https://iis2bleed.com/), with the status values Elastic Security Labs [describes](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection): a short-name 404 with Win32 status 0, excluding substatus 5, followed less than five minutes later by a 206 reply to the same client on the same IIS server and site. The two base rules feed only the correlation. |
| [Yamato Security IIS path and query confusion](https://github.com/Yamato-Security/iis-sigma-rules/blob/main/rules/yamato/iis_path_query_confusion.yml) | 1 | Original CVE-2026-105519 rule using the joined URI. The NemesIIS rule treats the question mark literally and requires an independent indicator when this pattern matches. |
| [Yamato Security web attack rules](https://github.com/Yamato-Security/iis-sigma-rules/tree/main/rules/yamato) | 11, 1 correlation, 1 base rule | Original rules for common web attacks. They check the decoded URI (`IISDecodedURI`), so encoded and double-encoded payloads match: SQL injection (including SQL Server procedures such as `xp_cmdshell`), cross-site scripting, OS command injection (including web shell commands), path traversal or file inclusion and server-side request forgery. These rules leave out 404 responses, which did not reach an existing page. Other rules report sensitive files that IIS served (200, 206 or 304) and forced browsing attempts for sensitive or administrative paths that IIS did not serve. Three more report scripts requested from upload folders, WebDAV writes (a script uploaded or a file moved) and the user agents of scanners and attack tools, matched with IIS's `+` for spaces. The password guessing correlation counts 401.1 responses with Win32 status 1326, 1909 or 1331 from one client: at least 20 within 5 minutes. IIS logs only the URI, so payloads in a POST body, a cookie or a header are not visible. Validated against a lab IIS 10 server with sqlmap, ffuf, nikto, nmap, hydra and hand-written payloads, and against IIS logs with ordinary traffic. |
| [OffSeq offline log hunter](https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/hunt_iis_logs.py) | 2 | MIT. Translated the Corelight Suspicious_Path and Code_Injection_Path predicates from Python to Sigma. The high rule requires the path indicators together with a Unicode line separator and a code marker. These are two checks from the hunter. Its HTTPERR, proxy, Azure WAF and client-correlation logic are outside this rule pack. |
| [Lars Ostmann's detections](https://github.com/uniqu3-us3r/Detections/tree/5e3da77cf50477ed003e4a4429e71fe3d7650a4b/Vulnerabilities/CVE-2026-142748%20%28NemesIIS%29) | 2 | MIT. Included both single-request rules. The compilation-path rule can also match decoded or reversibly repaired path text. Adapted rules have new IDs and reference the originals. The process and cross-event correlation rules require different evidence. |
| [IIS2heal compromise hunt](https://github.com/axoncs/IIS2heal/blob/5d14ddf16cb3a239830ae890ebdc15ed6880b7aa/Find-IISCompromise.ps1) | 7 standalone, 1 correlation, 2 base rules | MIT, Axon Consulting Services. Adapted the IIS log checks in `Find-IISCompromise.ps1` for NemesIIS and CVE-2026-105519. A bare mention of the name is insufficient. Requests containing indicators with a 2xx response are high-priority leads. Status and duration cannot establish execution. Possible shell filenames get the higher rating only on 200 or 206. The scanner groups requests by `IISCanonicalPath` and checks for a change in the original URI stem within each matching window. This additional check runs in the scanner after the Sigma correlation. An earlier redirect or denial provides context when `web.config` is unavailable. The dedicated HTTPERR checks in the original script are separate from this port. Its `Range` header, process, event log, file and persistence checks require other evidence. |

The web attack rules were tested on an IIS 10 server with ASP.NET, request filtering, WebDAV and Basic authentication. The test traffic came from sqlmap, ffuf, nikto, nmap, hydra and hand-written payloads, plus searches that resemble attacks. The tests also used IIS logs with ordinary traffic.

## Using the rules from Rust

```toml
[dependencies]
iis-sigma-rules = { git = "https://github.com/Yamato-Security/iis-sigma-rules", tag = "v1.0.0" }
```

`iis_sigma_rules::RULES` lists every rule file with its path, source link and YAML text, in the order a scanner should load them: single rules first, then correlation files. A correlation file holds the correlation rule followed by the base rules only it uses. `LICENSES` holds the licenses of the third-party rules and `DRL` the Detection Rule License.

## License

Yamato Security's rules, documentation and the Rust code in `src` are licensed under the [Detection Rule License 1.1](LICENSE.md). Third-party rules keep the licenses in [`licenses`](licenses): the Detection Rule License 1.1 for SigmaHQ, Apache 2.0 for BLuef0x27's kit and MIT for the OffSeq, Lars Ostmann and IIS2heal rules.
