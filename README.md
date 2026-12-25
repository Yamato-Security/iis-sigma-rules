# IIS Sigma Rules

[Kumade](https://github.com/Yamato-Security/kumade) and [Juntei](https://github.com/Yamato-Security/juntei) use this shared rule pack to scan IIS W3C access logs and HTTP.sys error logs (HTTPERR). Exchange and SharePoint detections use requests recorded by IIS. They need no Exchange HTTP Proxy or SharePoint ULS logs.

Both tools embed the rules and evaluate them with [sigma-rust](https://github.com/Yamato-Security/sigma-rust). Scans work offline. Point either command at a directory of `.log` files with W3C `#Fields:` headers.

```sh
kumade sigma-scan --logs ./logs -o ./kumade-results
juntei parse-file iis --sigma -d ./logs -o ./juntei-results
```

Juntei also supports `auto-parse --sigma`. For rule sources and license notices, use `kumade sigma-scan --rule-notices` or `juntei parse-file iis --rule-notices`.

## What the rules detect

| Area | Indicators |
|---|---|
| IIS and ASP.NET | NemesIIS (CVE-2026-142748), IIS2Bleed (CVE-2026-145705), path and query confusion (CVE-2026-105519), 8.3 short-name probes and possible web shells |
| Exchange | ProxyShell-style routing through Autodiscover and suspicious POSTs to static ECP or OWA resources |
| SharePoint | ToolPane requests with ToolShell indicators and requests for `spinstall*.aspx` scripts in SharePoint layouts |
| Web applications | SQL injection, SQL Server procedures, cross-site scripting, command injection, path traversal, file inclusion, server-side request forgery and POSTs to the F5 iControl Bash endpoint |
| Files | Requests for sensitive paths, forced browsing, scripts in upload folders and WebDAV writes |
| Discovery and authentication | Scanner user agents and 20 or more failed IIS logons from one client on one site within five minutes |

## Interpreting an alert

- **Distinguish a rejected probe from application activity.** In HTTPERR, [HTTP.sys records URL parsing failures](https://learn.microsoft.com/en-us/windows/win32/http/types-of-errors-logged-by-the-http-server-api) as `400 URL` or `403 Forbidden`. The generic XSS string rule skips these pairs. The NemesIIS URI rule still looks for specific indicators such as `aspnet_webadmin` but skips generic traversal alone. The original requests remain in the log. Neither exception applies to IIS site access logs.
- **Check the status and substatus.** For the six Yamato URI payload rules, ordinary `404` responses are suppressed. [IIS request filtering](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/) also uses `404`. The rules retain a matching payload on `404.5`, `404.11`, `404.18` or `404.19`. These codes indicate filtering. A substatus alone does not trigger an alert.
- **Distinguish uploads from file moves.** A successful `PUT` to a script or executable path is high priority. A successful WebDAV `MOVE` or `COPY` is a low-priority lead. Standard IIS logs usually omit the destination, so check file writes for the new name.
- **Check what the server returned.** An application can serve a login page with `200`. A [`304` response](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5) contains no response body. Check the method, response size and server-side evidence before concluding that someone read a file or ran code.
- **Check the context.** A web-shell filename can appear in multiple campaigns. A MOVE or COPY records the source path. The destination requires additional logging. For Exchange and SharePoint, correlate the request with application logs, worker process activity and file writes.

W3C fields depend on site configuration. The default logs omit request bodies. HTTPERR can record requests rejected before IIS reached a site. Both scanners exclude HTTPERR rows from correlations.

See [testing and public samples](VALIDATION.md) for repeatable checks and known limitations.

## Fields

The rules use the W3C field names in lower case, with typed numbers for `sc-status`, `sc-substatus`, `sc-win32-status`, `s-port`, `c-port` and `time-taken`. `cs(User-Agent)` becomes `cs-user-agent` and `cs(Referer)` becomes `cs-referer`. A `-` in a declared field is a Sigma `null`, and a field that `#Fields:` omits is absent. A keyword list without a field searches the raw W3C row.

Both scanners provide the following fields when available. Other Sigma backends may need equivalent mappings.

| Field | Meaning |
|---|---|
| `IISLogType` | `IIS` for a site access record and `HTTPERR` for an HTTP.sys error |
| `s-reason` | HTTP.sys error reason from the HTTPERR header. Read it together with `sc-status`. |
| `IISRawRequest` | The raw W3C row |
| `c-uri` | `cs-uri-stem` and `cs-uri-query` joined with `?` (HTTPERR: the logged `cs-uri`) |
| `IISDecodedURI` | `c-uri` with percent, double and `%u` encodings decoded and `+` as a space |
| `IISDecodedPath` | The decoded stem |
| `IISCanonicalPath` | The decoded stem in lower case without cookieless tokens, `;` parameters, `::$DATA`, trailing dots and spaces or repeated slashes, with backslashes as slashes |
| `IISRecoveredPath`, `IISAnsiControlPath` | Alternative readings of a stem that was converted between Windows-1252 and UTF-8 or that contains the ANSI byte 0x85 |
| `IISUsernameDash` | True when a declared `cs-username` contains `-` |
| `IISLogScope` | The server and site a request belongs to, for grouping in correlations |

## Sources and licenses

The pack contains **46 standalone rules and 3 correlations**. The correlations use 5 additional base rules, bringing the total to 54 Sigma documents in 49 YAML files. Alerts include the rule ID, author and source. Yamato Security's own rules in `rules/yamato` use the [Detection Rule License 1.1](LICENSE.md). The other rules keep their licenses, included in [`licenses`](licenses).

| Source | Included | Adaptation |
|---|---:|---|
| [SigmaHQ generic webserver directory](https://github.com/SigmaHQ/sigma/tree/97a340da810a1dc0a0f937caf462c912a9923528/rules/web/webserver_generic) | 13 | 12 original rules and one adapted [XSS rule](rules/sigmahq/web_xss_in_access_logs.yml) with an HTTPERR rejection filter. Detection Rule License 1.1. Fieldless keywords search the raw W3C row by substring. |
| [NemesIIS detection kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/blob/c3092750cd02a2e7207a2312aff2008522d62ddf/detections/siem-edr/sigma-nemesiis-exploit.yml) | 1 | Apache 2.0. Adapted the URI rule. Limit punctuation indicators to the path, quote a YAML metadata scalar, set severity to medium for a single indicator and require additional context for traversal on HTTP.sys URL rejections. The original rule flagged ordinary typographic quotes in two benign queries. The kit's other two rules require Windows event telemetry. |
| [IIS2Bleed rules in the same kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/blob/88268efe13fc3190a711c7ef5cc1c6c15e90278f/detections/siem-edr/sigma-iis2bleed.yml) | 2 | Apache 2.0. Included the rule for a 206 reply with Win32 status 998 unchanged. Adapted the rule for a request to the 8.3 short name of a config file to match regardless of case: Windows writes short names in upper case, and the original lower-case pattern did not match `WEB~1.CON`. The adapted rule has a new ID and references the original. The kit's bugcheck rule requires Windows event telemetry. |
| [Yamato Security IIS2Bleed correlation](https://github.com/Yamato-Security/iis-sigma-rules/blob/main/rules/yamato/iis2bleed_staging_then_partial_content.yml) | 1 correlation, 2 base rules | Written for Kumade and Juntei from the detection logic published by [Equixly](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/) and on [iis2bleed.com](https://iis2bleed.com/), with the status values Elastic Security Labs [describes](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection): a short-name 404 with Win32 status 0, excluding substatus 5, followed less than five minutes later by a 206 reply to the same client on the same IIS server and site. The two base rules feed only the correlation. |
| [Yamato Security IIS path and query confusion](https://github.com/Yamato-Security/iis-sigma-rules/blob/main/rules/yamato/iis_path_query_confusion.yml) | 1 | Original CVE-2026-105519 rule using the joined URI. The NemesIIS rule treats the question mark literally and requires an independent indicator when this pattern matches. |
| [Yamato Security web attack rules](https://github.com/Yamato-Security/iis-sigma-rules/tree/main/rules/yamato) | 12 standalone, 1 correlation, 1 base rule | Six URI payload rules, five file and upload rules, scanner identification and an authentication correlation. The latter counts `401.1` with Win32 status 1326, 1909 or 1331. |
| [Exchange and SharePoint](rules/yamato) | 4 | Adapted for W3C field placement and decoding from [SigmaHQ Exchange](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules-emerging-threats/2021/Exploits/ProxyShell-Exploit), [SigmaHQ SharePoint](https://github.com/SigmaHQ/sigma/tree/9860d0e7c7dff5cb1bc465b3fb4f0c9a781a1072/rules-emerging-threats/2025/Exploits/CVE-2025-53770) and incident reports linked in the rules. Each rule has its own ID and credits the original authors. |
| [Short-name probes](rules/yamato/iis_short_name_probe.yml) and [F5 management requests](rules/yamato/iis_f5_management_post.yml) | 2 | The original SigmaHQ rules search the query. These companion rules examine the normalized path, which IIS records separately. |
| [OffSeq offline log hunter](https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/hunt_iis_logs.py) | 2 | MIT. Translated the Corelight Suspicious_Path and Code_Injection_Path predicates from Python to Sigma. The high rule requires the path indicators together with a Unicode line separator and a code marker. These are two checks from the hunter. Its HTTPERR, proxy, Azure WAF and client-correlation logic are outside this rule pack. |
| [Lars Ostmann's detections](https://github.com/uniqu3-us3r/Detections/tree/5e3da77cf50477ed003e4a4429e71fe3d7650a4b/Vulnerabilities/CVE-2026-142748%20%28NemesIIS%29) | 2 | MIT. Included both single-request rules. The compilation-path rule can also match decoded or reversibly repaired path text. Adapted rules have new IDs and reference the originals. The process and cross-event correlation rules require different evidence. |
| [IIS2heal compromise hunt](https://github.com/axoncs/IIS2heal/blob/5d14ddf16cb3a239830ae890ebdc15ed6880b7aa/Find-IISCompromise.ps1) | 7 standalone, 1 correlation, 2 base rules | MIT, Axon Consulting Services. Adapted the IIS log checks in `Find-IISCompromise.ps1` for NemesIIS and CVE-2026-105519. A bare mention of the name is insufficient. Requests containing indicators with a 2xx response are high-priority leads. Status and duration cannot establish execution. The two filename alerts use generic titles because these paths predate NemesIIS. They get the higher rating only on 200 or 206. The scanner groups requests by `IISCanonicalPath` and checks for a change in the original URI stem within each matching window. This additional check runs in the scanner after the Sigma correlation. An earlier redirect or denial provides context when `web.config` is unavailable. The dedicated HTTPERR checks in the original script are separate from this port. Its `Range` header, process, event log, file and persistence checks require other evidence. |

## Using the rules from Rust

Before the first release, pin the same reviewed commit in both tools with `rev`. Once `v1.0.0` is published, use the release tag in both manifests.

```toml
[dependencies]
iis-sigma-rules = { git = "https://github.com/Yamato-Security/iis-sigma-rules", tag = "v1.0.0" }
```

`iis_sigma_rules::RULES` lists every rule file with its path, source link and YAML text, in the order a scanner should load them: single rules first, then correlation files. A correlation file holds the correlation rule followed by the base rules only it uses. `LICENSES` holds the licenses of the third-party rules and `DRL` the Detection Rule License.

## License

Yamato Security's rules, documentation and the Rust code in `src` are licensed under the [Detection Rule License 1.1](LICENSE.md). Third-party rules keep the licenses in [`licenses`](licenses): the Detection Rule License 1.1 for SigmaHQ, Apache 2.0 for BLuef0x27's kit and MIT for the OffSeq, Lars Ostmann and IIS2heal rules.
