# Testing the IIS rules

## Local tests

Run `cargo test` to check the rule inventory, IDs, compilation, correlation inputs and positive and negative examples. Only the tests depend on [sigma-rust 0.7.4](https://github.com/Yamato-Security/sigma-rust/tree/v0.7.4). Use current stable Rust for tests. The embedded library itself still builds with Rust 1.85.

The [rule tests](src/detections.rs) start with the fields an IIS scanner supplies. For a change to paths, encodings or W3C field placement, also test the actual log parsers. Build both tools against the **same rule revision**. Adding a directory of bundled rules to a binary that already has those IDs will cause duplicate-ID errors.

## HTTP.sys rejection checks

Replay the same indicators with different log sources. The table gives the expected result for the two named rules. Other rules evaluate each row independently.

| Input | Cross Site Scripting Strings on a GET with `document.cookie` | NemesIIS URI rule on generic traversal | NemesIIS URI rule on traversal targeting WinSxS |
|---|---|---|---|
| HTTPERR with `400 URL` or `403 Forbidden` | Skip | Skip | Match |
| HTTPERR with `400 BadRequest`, `400 Forbidden` or `403 URL` | Match | Match | Match |
| IIS site log with status `400` or `403` | Match | Match | Match |

The unit tests also cover missing fields, an unrelated status and specific ASP.NET indicators. HTTPERR may contain genuine attack attempts. Keep the raw log for investigations of rejected traffic.

## Compare the two scanners

Put the test logs under `logs/W3SVC1`. Keep logs from different sites separate so a correlation cannot span two sites. For this comparison use the same site and computer names and a fresh output directory per scanner.

```sh
kumade sigma-scan --logs logs -t jsonl -o kumade-results
juntei parse-file iis --sigma -d logs -t jsonl -o juntei-results
```

For a single test file per run, compare alerts with the following commands. They ignore differences in source directory and output column order, and preserve duplicate alerts.

```sh
jq -r '[.SourceLine,.RuleID,.Level] | @tsv' kumade-results/SigmaAlerts.jsonl | LC_ALL=C sort > kumade.tsv
jq -r '[.SourceLine,.RuleID,.Level] | @tsv' juntei-results/IIS-SigmaAlerts.jsonl | LC_ALL=C sort > juntei.tsv
diff -u kumade.tsv juntei.tsv
```

For multiple files, compare the relative source filename as well. Check the parsed row count before interpreting a zero-alert result. An IIS log with no usable `#Fields:` header cannot establish column order.

## Public IIS samples

The links below pin the source revisions. Keep the original files unchanged. If a download starts with `version https://git-lfs.github.com/spec/v1`, download the Git LFS content before scanning. No request needs to be sent to a server.

| Sample | Requests | Expected observations |
|---|---:|---|
| [OffSeq lab](https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/tests/hunter/fixtures/w3c_lab.log) | 31 | High or critical matches on lines 21–23 and 29–33. |
| [OffSeq benign controls](https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/tests/hunter/fixtures/benign.log) | 16 | No alerts. This small set cannot establish a production false-positive rate. |
| [OffSeq Windows-1252](https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/tests/hunter/fixtures/ansi_cp1252.log) | 2 | Only the first data row matches. Preserve the original byte encoding. |
| [NemesIIS scanner examples](https://github.com/swiru95/nemesiis-scan/blob/b64769ddd6ce28f2102488e343d6e17fbe634280/examples/w3svc.log) | 55 | Eight distinct rule IDs match, including the payload and scanner checks. |
| [Splunk NemesIIS](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/emerging_threats/nemesiis/iis.log) | 2 | Both requests have payload indicators. One returned 500 and the other 200. |
| [Splunk IIS2Bleed](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/emerging_threats/iis2bleed/iis.log) | 18 | Four short-name probes on lines 9, 10, 17 and 18. The capture lacks a 206 response, so the ordered correlation must stay silent. |

## Samples that require preparation

**Exchange.** The [Splunk ProxyShell log](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/attack_techniques/T1190/proxyshell/proxyshell.log) contains 48 W3C rows with the field declaration omitted. For this file only, prepend the following 25-field header to a working copy. The Autodiscover routing rule should match all 48 requests, including the two XML endpoint requests.

```text
#Fields: date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs-version cs(User-Agent) cs(Cookie) cs(Referer) cs-host sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken X-Forwarded-For Content-Type https
```

The [Splunk Exchange 2016 export](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/suspicious_behaviour/exchange_2016_iis/exchange_2016_iis.log) mixes attack and background traffic. Its metadata is interleaved with rows, including a final `#Software:` with no following `#Fields:`. For this sample all field declarations match and the data rows have 15 fields. On a working copy keep one declaration followed by all 55,689 data rows in order. A POST to an ECP JavaScript resource should match. The seven local OWA navigation and sign-in URLs should not raise SSRF alerts.

**SharePoint.** Splunk's [ToolPane](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/attack_techniques/T1190/sharepoint/toolpane.log) and [spinstall](https://github.com/splunk/attack_data/blob/9eeb7b54cba8d8b79988f8c9f9ce505d1eadcd76/datasets/attack_techniques/T1190/sharepoint/spinstall0.log) samples contain network sensor JSON. The replay tests only the HTTP fields available to a W3C logger. Neither scanner reads these JSON files directly.

1. Select `event_type == "http"` and keep the UTC date and whole-second time. Split `http.url` at its first `?`. Use `-` for an absent query or referrer.
2. Write one row per request under the following header. Map addresses from `dest_ip` and `src_ip`, port from `dest_port`, and method, user agent, referrer and status from the `http` object. Replace spaces within a field with `+`.
3. Two requests occur in both files. After removing duplicate rows, expect two ToolPane matches and six spinstall matches. [Eye Security's IIS example](https://labs.eye.security/sharepoint-under-siege/) shows the corresponding W3C path and referrer.

```text
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) cs(Referer) sc-status
```
