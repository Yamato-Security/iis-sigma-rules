# Changes

## Unreleased

- Move the IIS rules of Kumade and Juntei here, so both programs use the same rules: 13 SigmaHQ webserver rules, 15 community rule files for NemesIIS, IIS2Bleed and CVE-2026-105519 and 2 Yamato Security rules.
- Add rules for common web attacks: SQL injection, SQL Server command execution, cross-site scripting, OS command injection and web shell commands, path traversal and file inclusion, server-side request forgery, sensitive files served, forced browsing attempts, scripts in upload folders, WebDAV uploads, the user agents of scanners and attack tools and password guessing against IIS authentication.
