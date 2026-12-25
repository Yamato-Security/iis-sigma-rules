// The data crate must not add a Sigma dependency to scanner builds. In tests use
// the scanners' engine, including its handling of regex and typed numeric fields.
use crate::RULES;
use sigma_rust::{
    CorrelationEngine, Event, Rule, correlation::parse_correlation_rule_from_yaml, rule_from_yaml,
};

#[test]
fn every_document_compiles_and_correlation_inputs_resolve() {
    for file in RULES {
        let mut documents = file.yaml.split("\n---\n");
        let correlation = file.correlation.then(|| {
            parse_correlation_rule_from_yaml(documents.next().unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", file.path))
        });
        let rules: Vec<_> = documents
            .map(|yaml| rule_from_yaml(yaml).unwrap_or_else(|e| panic!("{}: {e}", file.path)))
            .collect();
        // Both scanners skip rules whose log source falls outside these values.
        for rule in &rules {
            let log = &rule.logsource;
            assert!(
                log.category.as_deref() == Some("webserver")
                    && log
                        .service
                        .as_deref()
                        .is_none_or(|s| s.eq_ignore_ascii_case("iis"))
                    && log.product.as_deref().is_none_or(|p| {
                        p.eq_ignore_ascii_case("windows") || p.eq_ignore_ascii_case("iis")
                    }),
                "{}: unsupported log source",
                file.path
            );
            assert!(rule.id.is_some(), "{}: missing rule ID", file.path);
        }
        if let Some(correlation) = correlation {
            assert!(
                correlation.id.is_some(),
                "{}: missing correlation ID",
                file.path
            );
            assert!(!correlation.correlation.rules.is_empty(), "{}", file.path);
            CorrelationEngine::parse_timespan(&correlation.correlation.timespan).unwrap();
            for name in &correlation.correlation.rules {
                assert!(
                    rules.iter().any(|r| r.name.as_ref() == Some(name)),
                    "{}: missing {name}",
                    file.path
                );
            }
        }
    }
}

// Exercise the fields produced by both scanners. Log parsing and decoding remain
// in their integration tests. All examples here are synthetic.
fn rule(name: &str) -> Rule {
    rule_at(&format!("rules/yamato/iis_{name}.yml"))
}

fn rule_at(path: &str) -> Rule {
    let file = RULES.iter().find(|r| r.path == path).unwrap();
    rule_from_yaml(file.yaml).unwrap()
}

fn request(method: &str, uri: &str, status: i64) -> Event {
    let path = uri.split('?').next().unwrap();
    let mut event = Event::from([
        ("IISLogType", "IIS"),
        ("cs-method", method),
        ("c-uri", uri),
        ("IISDecodedURI", uri),
    ]);
    event.insert("IISCanonicalPath", path.to_ascii_lowercase());
    event.insert("sc-status", status);
    event
}

#[test]
fn only_explicit_http_sys_parse_rejections_filter_generic_probes() {
    let nemesiis = rule_at("rules/community/bluefox.yml");
    let xss = rule_at("rules/sigmahq/web_xss_in_access_logs.yml");
    for (check, uri) in [
        (&nemesiis, r"/assets\..\..\Windows\win.ini"),
        (&nemesiis, "/assets/.../settings.ini"),
        (&xss, "/search?document.cookie"),
    ] {
        let mut probe = Event::from([
            ("cs-method", "GET"),
            ("c-uri", uri),
            ("IISDecodedURI", uri),
            ("IISRawRequest", uri),
        ]);
        if let Some((_, query)) = uri.split_once('?') {
            probe.insert("cs-uri-query", query);
        }
        let mut no_status = probe.clone();
        no_status.insert("IISLogType", "HTTPERR");
        no_status.insert("s-reason", "URL");
        assert!(check.is_match(&no_status), "missing status: {uri}");

        for (status, reason, rejected) in [
            (400, "URL", true),
            (403, "Forbidden", true),
            (400, "Forbidden", false),
            (403, "URL", false),
            (400, "BadRequest", false),
            (503, "QueueFull", false),
            (200, "URL", false),
        ] {
            let mut event = probe.clone();
            event.insert("sc-status", status);
            let mut no_reason = event.clone();
            no_reason.insert("IISLogType", "HTTPERR");
            assert!(check.is_match(&no_reason), "missing reason: {uri}");
            event.insert("s-reason", reason);
            assert!(check.is_match(&event), "missing source: {uri}");
            event.insert("IISLogType", "HTTPERR");
            assert_eq!(check.is_match(&event), !rejected, "{uri} {status} {reason}");
            event.insert("IISLogType", "IIS");
            assert!(check.is_match(&event), "site log: {uri} {status} {reason}");
        }
    }
}

#[test]
fn rejected_requests_keep_specific_aspnet_indicators() {
    let nemesiis = rule_at("rules/community/bluefox.yml");
    for (status, reason) in [(400, "URL"), (403, "Forbidden")] {
        for uri in [
            "/aspnet_webadmin/",
            "/view%E2%80%A8.aspx",
            r"/assets\..\WinSxS\component",
            "/assets/.../aspnet_client/",
            "/(X(test))/.../page",
        ] {
            let mut event = request("GET", uri, status);
            event.insert("IISLogType", "HTTPERR");
            event.insert("s-reason", reason);
            event.insert("cs-uri-stem", uri);
            assert!(nemesiis.is_match(&event), "{uri} {status} {reason}");
        }
    }
}

#[test]
fn exchange_requires_both_the_front_end_and_a_suspicious_route_or_method() {
    let proxy = rule("exchange_autodiscover_routing");
    for route in [
        "/PowerShell/",
        "/EWS/Exchange.asmx",
        "/mapi/nspi",
        "/autodiscover/autodiscover.xml",
    ] {
        let uri = format!("/Autodiscover/Autodiscover.json?@example.test{route}");
        assert!(proxy.is_match(&request("POST", &uri, 200)), "{route}");
    }
    for uri in [
        "/autodiscover/autodiscover.json?Email=user@example.test&Protocol=Rest",
        "/autodiscover/autodiscover.json?next=/powershelltutorial",
        "/powershell/?X-Rps-CAT=example",
        "/search?q=/autodiscover/autodiscover.json?/powershell/",
    ] {
        assert!(!proxy.is_match(&request("POST", uri, 200)), "{uri}");
    }
    let post = rule("exchange_static_resource_post");
    assert!(post.is_match(&request("POST", "/ecp/test.js", 200)));
    assert!(post.is_match(&request(
        "POST",
        "/owa/auth/current/themes/resources/test.css",
        403
    )));
    assert!(!post.is_match(&request("GET", "/ecp/test.js", 200)));
    assert!(!post.is_match(&request("POST", "/ecp/service.svc", 200)));
}

#[test]
fn sharepoint_distinguishes_an_editor_from_tool_shell_indicators() {
    let tool = rule("sharepoint_toolpane");
    let uri = "/sites/docs/_layouts/15/ToolPane.aspx?DisplayMode=Edit";
    let mut event = request("POST", uri, 302);
    assert!(!tool.is_match(&event));
    event.insert("cs-referer", "https://example.test/_layouts/SignOut.aspx");
    assert!(tool.is_match(&event));
    event.insert("cs-method", "GET");
    assert!(!tool.is_match(&event));
    // Sites can omit the referrer column or log the fields in a different order.
    let query = "/_layouts/15/ToolPane.aspx?a=/ToolPane.aspx&DisplayMode=Edit";
    assert!(tool.is_match(&request("POST", query, 200)));
    assert!(!tool.is_match(&request(
        "POST",
        "/_layouts/15/ToolPane.aspx?a=/ToolPane.aspx.bak&DisplayMode=Edit",
        200
    )));

    let script = rule("sharepoint_spinstall");
    for name in ["spinstall", "SPINSTALL0", "spinstall2"] {
        assert!(script.is_match(&request("GET", &format!("/_layouts/15/{name}.aspx"), 200)));
    }
    for uri in [
        "/spinstall0.aspx",
        "/_layouts/15/spinstall0.aspx.txt",
        "/_layouts/15/spinstallation.aspx",
    ] {
        assert!(!script.is_match(&request("GET", uri, 200)), "{uri}");
    }
}

#[test]
fn sensitive_reads_probes_and_writes_stay_distinct() {
    let sensitive = rule("sensitive_file_served");
    let probe = rule("forced_browsing");
    let write = rule("webdav_upload");
    let moved = rule("webdav_move_or_copy");
    let script = rule("script_in_upload_folder");
    for method in ["HEAD", "PUT", "DELETE", "OPTIONS", "PROPFIND"] {
        assert!(
            !sensitive.is_match(&request(method, "/web.config", 200)),
            "{method}"
        );
    }
    for status in [200, 206, 304] {
        let read = request("GET", "/web.config", status);
        assert!(sensitive.is_match(&read));
        assert!(!probe.is_match(&read));
    }
    let mut missing = request("GET", "/web.config", 404);
    assert!(probe.is_match(&missing));
    missing.insert("sc-status", None);
    // A probe remains useful when IIS omits the outcome. It must never be
    // promoted to a successful response on that basis.
    assert!(probe.is_match(&missing));
    assert!(!sensitive.is_match(&missing));
    assert!(probe.is_match(&Event::from([
        ("IISLogType", "IIS"),
        ("IISCanonicalPath", "/.git/config")
    ])));
    let put = request("PUT", "/web.config", 201);
    assert!(write.is_match(&put));
    assert!(!moved.is_match(&put));
    for method in ["MOVE", "COPY"] {
        let event = request(method, "/docs/summary.txt", 204);
        assert!(moved.is_match(&event));
        assert!(!write.is_match(&event));
        assert!(!moved.is_match(&request(method, "/docs/summary.txt", 403)));
    }
    assert!(!probe.is_match(&put));
    assert!(!script.is_match(&request("PUT", "/uploads/test.aspx", 201)));
    assert!(script.is_match(&request("POST", "/uploads/test.aspx/path", 500)));
    assert!(!script.is_match(&request("GET", "/uploads/test.aspx.txt", 200)));
}

#[test]
fn payloads_rejected_by_request_filtering_are_visible() {
    for (name, uri) in [
        ("sql_injection", "/item?id=1 UNION SELECT 1"),
        ("sql_server_command_execution", "/item?id=xp_cmdshell"),
        ("os_command_injection", "/item?cmd=whoami"),
        ("xss", "/item?q=<script>"),
        ("path_traversal", "/item?file=../../../file"),
        ("ssrf", "/item?url=https://127.0.0.1/"),
    ] {
        let rule = rule(name);
        let mut event = request("GET", uri, 404);
        assert!(!rule.is_match(&event), "{name}");
        for code in [5, 11, 18, 19] {
            event.insert("sc-substatus", code);
            assert!(rule.is_match(&event), "{name} 404.{code}");
        }
        event.insert("IISLogType", "HTTPERR");
        assert!(!rule.is_match(&event), "{name}");
        let mut benign = request("GET", "/report?page=1", 404);
        benign.insert("sc-substatus", 19);
        assert!(!rule.is_match(&benign), "{name}");
    }
}

#[test]
fn decoded_payloads_and_similar_looking_searches() {
    for (name, positive, negative) in [
        (
            "sql_injection",
            "1 UNION/*test*/ALL/*comment*/SELECT 1",
            "union station",
        ),
        ("xss", "<svg onload=print()>", "print()"),
        (
            "ssrf",
            "http://169.254.169.254/latest/",
            "what is 169.254.169.254?",
        ),
        (
            "ssrf",
            "http://metadata.google.internal/",
            "http://metadata.google.internal.example.org/",
        ),
    ] {
        let rule = rule(name);
        assert!(
            rule.is_match(&request("GET", &format!("/view?p={positive}"), 200)),
            "{name}"
        );
        assert!(
            !rule.is_match(&request("GET", &format!("/view?p={negative}"), 200)),
            "{name}"
        );
    }
}

#[test]
fn a_local_owa_redirect_cannot_mask_an_independent_ssrf_indicator() {
    let rule = rule("ssrf");
    let uri = "/owa/auth/logon.aspx?url=https://localhost/ecp/";
    let mut event = request("GET", uri, 200);
    assert!(rule.is_match(&event));
    event.insert("c-ip", "::1");
    assert!(!rule.is_match(&event));
    for target in ["http://169.254.169.254/", "http://localhost:8080/admin"] {
        event.insert("IISDecodedURI", format!("{uri}&next={target}"));
        assert!(rule.is_match(&event), "{target}");
    }
}

#[test]
fn legacy_traversal_distinguishes_a_parent_segment_from_a_filename() {
    let traversal = rule("path_traversal");
    for (raw, decoded, expected) in [
        ("%u005c.%u002e%u005c%u005C", r"\..\\", true),
        ("..%u2215item", "..∕item", true),
        ("..%c0%af..%c0%af", "..��..��", true),
        ("version%u002e1", "version.1", false),
        ("category%u002fitem", "category/item", false),
    ] {
        let mut event = request("GET", &format!("/docs/?{decoded}"), 200);
        event.insert("c-uri", format!("/docs/?{raw}"));
        assert_eq!(traversal.is_match(&event), expected, "{raw}");
    }
}

#[test]
fn path_indicators_work_without_a_query_field() {
    let short = rule("short_name_probe");
    assert!(short.is_match(&request("OPTIONS", "/docs/*~1*/a.aspx", 404)));
    for path in [
        "/docs/REPORT~1.PDF",
        "/docs/*/REPORT~1.PDF",
        "/search?q=*~1*",
    ] {
        assert!(!short.is_match(&request("GET", path, 200)), "{path}");
    }
    let f5 = rule("f5_management_post");
    assert!(f5.is_match(&request("POST", "/mgmt/tm/util/bash", 403)));
    assert!(!f5.is_match(&request("GET", "/mgmt/tm/util/bash", 200)));
    assert!(!f5.is_match(&request("POST", "/mgmt/tm/util/bashful", 200)));
}

#[test]
fn sorting_by_a_host_name_is_different_from_a_command_parameter() {
    let cmd = rule("os_command_injection");
    assert!(!cmd.is_match(&request("GET", "/reports?sort=hostname", 200)));
    assert!(cmd.is_match(&request("GET", "/reports?cmd=hostname", 200)));
    assert!(cmd.is_match(&request("GET", "/reports?sort=hostname&cmd=whoami", 200)));
}
