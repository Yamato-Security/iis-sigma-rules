//! Sigma rules for detecting attacks in IIS W3C and HTTPERR logs.
//!
//! The rules are compiled into the program, so a scan needs no rule files and no Internet
//! connection. Several rules read fields that only the Kumade and Juntei IIS scanners derive,
//! such as `IISDecodedURI`, `IISCanonicalPath` and `IISLogScope`. See the README.

/// One rule file.
#[derive(Clone, Copy, Debug)]
pub struct RuleFile {
    /// The path in this repository, such as `rules/yamato/iis_sql_injection.yml`.
    pub path: &'static str,
    /// Where the detection logic comes from. Scanners show this in their alerts.
    pub source: &'static str,
    /// Whether the file holds a correlation rule followed by the base rules only it uses.
    /// Every other file holds exactly one rule.
    pub correlation: bool,
    /// The YAML text.
    pub yaml: &'static str,
}

/// The license of third-party rules.
#[derive(Clone, Copy, Debug)]
pub struct License {
    /// The path in this repository, such as `licenses/sigmahq.txt`.
    pub path: &'static str,
    pub text: &'static str,
}

/// This version of the rules.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! rules {
    ($correlation:literal, $folder:literal, $source:expr, [$($name:literal),+ $(,)?]) => {
        [$(RuleFile {
            path: concat!("rules/", $folder, "/", $name, ".yml"),
            source: $source,
            correlation: $correlation,
            yaml: include_str!(concat!("../rules/", $folder, "/", $name, ".yml")),
        }),+]
    };
}

/// Rules written for this repository, each linked to its own file.
macro_rules! yamato {
    ($correlation:literal, [$($name:literal),+ $(,)?]) => {
        [$(RuleFile {
            path: concat!("rules/yamato/", $name, ".yml"),
            source: yamato_source!($name),
            correlation: $correlation,
            yaml: include_str!(concat!("../rules/yamato/", $name, ".yml")),
        }),+]
    };
}

macro_rules! yamato_source {
    ($name:literal) => {
        concat!(
            "https://github.com/Yamato-Security/iis-sigma-rules/blob/v",
            env!("CARGO_PKG_VERSION"),
            "/rules/yamato/",
            $name,
            ".yml"
        )
    };
}

const SIGMAHQ: [RuleFile; 13] = rules!(
    false,
    "sigmahq",
    "https://github.com/SigmaHQ/sigma/tree/97a340da810a1dc0a0f937caf462c912a9923528/rules/web/webserver_generic",
    [
        "web_f5_tm_utility_bash_api_request",
        "web_iis_tilt_shortname_scan",
        "web_java_payload_in_access_logs",
        "web_jndi_exploit",
        "web_path_traversal_exploitation_attempt",
        "web_source_code_enumeration",
        "web_sql_injection_in_access_logs",
        "web_ssti_in_access_logs",
        "web_susp_useragents",
        "web_susp_windows_path_uri",
        "web_webshell_regeorg",
        "web_win_webshells_in_access_logs",
        "web_xss_in_access_logs",
    ]
);
const BLUEFOX: [RuleFile; 1] = rules!(
    false,
    "community",
    "https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/tree/c3092750cd02a2e7207a2312aff2008522d62ddf",
    ["bluefox"]
);
const IIS2BLEED_KIT: [RuleFile; 2] = rules!(
    false,
    "community",
    "https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit/blob/88268efe13fc3190a711c7ef5cc1c6c15e90278f/detections/siem-edr/sigma-iis2bleed.yml",
    [
        "iis2bleed_short_name_config",
        "iis2bleed_partial_content_noaccess",
    ]
);
const OFFSEQ: [RuleFile; 2] = rules!(
    false,
    "community",
    "https://github.com/offseq/nemesiis-check/blob/bffb494ed23cdb03e9acdf19071d47d9f28be6c2/hunt_iis_logs.py",
    ["offseq_path", "offseq_code"]
);
const OSTMANN: [RuleFile; 2] = rules!(
    false,
    "community",
    "https://github.com/uniqu3-us3r/Detections/tree/5e3da77cf50477ed003e4a4429e71fe3d7650a4b",
    [
        "web_cve_2026_142748_aspnet_path_code_injection",
        "web_cve_2026_142748_winsxs_traversal",
    ]
);
const YAMATO_RULES: [RuleFile; 19] = yamato!(
    false,
    [
        "iis_path_query_confusion",
        "iis_sql_injection",
        "iis_sql_server_command_execution",
        "iis_xss",
        "iis_os_command_injection",
        "iis_path_traversal",
        "iis_ssrf",
        "iis_sensitive_file_served",
        "iis_script_in_upload_folder",
        "iis_webdav_upload",
        "iis_webdav_move_or_copy",
        "iis_forced_browsing",
        "iis_scanner_user_agent",
        "iis_exchange_autodiscover_routing",
        "iis_exchange_static_resource_post",
        "iis_sharepoint_toolpane",
        "iis_sharepoint_spinstall",
        "iis_short_name_probe",
        "iis_f5_management_post",
    ]
);
const IIS2HEAL: &str = "https://github.com/axoncs/IIS2heal/blob/5d14ddf16cb3a239830ae890ebdc15ed6880b7aa/Find-IISCompromise.ps1";
const IIS2HEAL_RULES: [RuleFile; 7] = rules!(
    false,
    "community",
    IIS2HEAL,
    [
        "iis2heal_nemesiis_payload",
        "iis2heal_nemesiis_success",
        "iis2heal_nemesiis_slow_error",
        "iis2heal_post_exploitation_served",
        "iis2heal_post_exploitation_request",
        "iis2heal_nemesiis_scanner_agent",
        "iis2heal_cve_2026_105519_odd_spelling",
    ]
);
const YAMATO_CORRELATIONS: [RuleFile; 1] =
    yamato!(true, ["iis2bleed_staging_then_partial_content"]);
const IIS2HEAL_CORRELATIONS: [RuleFile; 1] = rules!(
    true,
    "community",
    IIS2HEAL,
    ["iis2heal_cve_2026_105519_refused_then_allowed"]
);
const YAMATO_WEB_CORRELATIONS: [RuleFile; 1] = yamato!(true, ["iis_authentication_brute_force"]);

const fn join<const N: usize>(parts: &[&[RuleFile]]) -> [RuleFile; N] {
    let mut out = [RuleFile {
        path: "",
        source: "",
        correlation: false,
        yaml: "",
    }; N];
    let (mut i, mut n) = (0, 0);
    while i < parts.len() {
        let mut j = 0;
        while j < parts[i].len() {
            out[n] = parts[i][j];
            n += 1;
            j += 1;
        }
        i += 1;
    }
    assert!(n == N, "RULES has the wrong length");
    out
}

/// Every rule file, in the order scanners load them: single rules first, then correlation
/// files. Alerts for one request follow this order.
pub const RULES: &[RuleFile] = &join::<49>(&[
    &SIGMAHQ,
    &BLUEFOX,
    &IIS2BLEED_KIT,
    &OFFSEQ,
    &OSTMANN,
    &YAMATO_RULES,
    &IIS2HEAL_RULES,
    &YAMATO_CORRELATIONS,
    &IIS2HEAL_CORRELATIONS,
    &YAMATO_WEB_CORRELATIONS,
]);

macro_rules! licenses {
    ($($name:literal),+ $(,)?) => {
        &[$(License {
            path: concat!("licenses/", $name, ".txt"),
            text: include_str!(concat!("../licenses/", $name, ".txt")),
        }),+]
    };
}

/// The licenses of the third-party rules. Yamato Security's rules use the Detection Rule
/// License 1.1 in [`DRL`].
pub const LICENSES: &[License] = licenses!("sigmahq", "bluefox", "offseq", "uniqu3", "iis2heal");

/// The Detection Rule License 1.1 of Yamato Security's rules in `rules/yamato`.
pub const DRL: &str = include_str!("../LICENSE.md");

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    fn files(dir: &Path, ext: &str, out: &mut BTreeSet<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, ext, out);
            } else if path.extension().is_some_and(|e| e == ext) {
                let root = Path::new(env!("CARGO_MANIFEST_DIR"));
                let relative = path.strip_prefix(root).unwrap();
                out.insert(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    #[test]
    fn every_rule_and_license_file_is_listed_once() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut on_disk = BTreeSet::new();
        files(&root.join("rules"), "yml", &mut on_disk);
        let listed: BTreeSet<_> = RULES.iter().map(|r| r.path.to_owned()).collect();
        assert_eq!(listed.len(), RULES.len(), "a rule file is listed twice");
        assert_eq!(listed, on_disk);
        let mut on_disk = BTreeSet::new();
        files(&root.join("licenses"), "txt", &mut on_disk);
        let listed: BTreeSet<_> = LICENSES.iter().map(|l| l.path.to_owned()).collect();
        assert_eq!(listed, on_disk);
    }

    #[test]
    fn rule_ids_are_unique_and_correlation_files_are_marked() {
        let mut ids = BTreeSet::new();
        let mut seen_correlation = false;
        let mut documents = 0;
        for rule in RULES {
            assert!(!rule.yaml.contains('\t'), "{}: tab in YAML", rule.path);
            let docs = rule.yaml.split("\n---\n").count();
            documents += docs;
            let has_correlation = rule.yaml.lines().any(|l| l == "correlation:");
            assert_eq!(rule.correlation, has_correlation, "{}", rule.path);
            assert_eq!(docs > 1, rule.correlation, "{}", rule.path);
            // Single rules come first, so their alerts keep their order.
            assert!(rule.correlation || !seen_correlation, "{}", rule.path);
            seen_correlation |= rule.correlation;
            for line in rule.yaml.lines() {
                if let Some(id) = line.strip_prefix("id: ") {
                    assert!(
                        ids.insert(id.trim().to_owned()),
                        "{}: duplicate ID {id}",
                        rule.path
                    );
                }
            }
        }
        assert_eq!(
            ids.len(),
            documents,
            "one ID per rule, base rule and correlation"
        );
    }

    #[test]
    fn yamato_rules_link_to_their_file_in_this_version() {
        for rule in RULES.iter().filter(|r| r.path.starts_with("rules/yamato/")) {
            let link = format!(
                "https://github.com/Yamato-Security/iis-sigma-rules/blob/v{VERSION}/{}",
                rule.path
            );
            assert_eq!(rule.source, link);
            assert!(
                rule.yaml.contains("author: Zach Mathis (@yamatosecurity)"),
                "{}",
                rule.path
            );
        }
    }
}

#[cfg(test)]
mod detections;
