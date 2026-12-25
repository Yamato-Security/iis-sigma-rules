# Changes

## 1.0.1

- Rename the broad NemesIIS URI alert to `IIS Path Traversal or Suspicious ASP.NET URI`. Its rule ID, severity and matching logic are unchanged.
- Add regression tests for XSS and traversal attempts rejected by HTTP.sys and for ordinary requests with the same status and reason.

## 1.0.0

- Move the IIS rules of Kumade and Juntei here, so both programs use the same rules: 13 SigmaHQ webserver rules, 15 community rule files for NemesIIS, IIS2Bleed and CVE-2026-105519 and 2 Yamato Security rules.
- Add rules for common web attacks: SQL injection, SQL Server command execution, cross-site scripting, OS command injection and web shell commands, path traversal and file inclusion, server-side request forgery, possible sensitive-file exposure, forced browsing attempts, scripts in upload folders, WebDAV uploads, the user agents of scanners and attack tools and password guessing against IIS authentication.
- Add six W3C detections for Exchange Autodiscover routing, POSTs to static Exchange resources, SharePoint ToolPane and spinstall requests, wildcard short-name probes and POSTs to the F5 management endpoint.
- Keep payload indicators from four IIS request-filtering substatuses. Recognize SQL comments between UNION and SELECT and script requests with trailing path information.
- Distinguish file reads from writes and cache checks. Separate high-priority script uploads from routine WebDAV moves and copies. Reduce alerts on local Exchange redirects, ordinary filenames, search terms and sort fields. Avoid attributing a generic web-shell filename to a specific exploit.
- Test the YAML and correlations with the same Sigma engine used by both scanners. Document the public log samples and how to replay them in [VALIDATION.md](VALIDATION.md).
