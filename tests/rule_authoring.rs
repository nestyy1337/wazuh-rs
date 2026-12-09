mod common;

use common::{Reply, Server, batch};
use serde_json::json;
use wazuh_rs::{
    content::ContentKind,
    rule_authoring::{CustomRule, IpMatch, ListLookup, Pattern, RegexType, RuleFile},
};

fn fixture() -> CustomRule {
    CustomRule::new(110001, 5, "Wazuh Rust compatibility fixture event.")
        .decoded_as("json")
        .field(
            "wazuh_rs_fixture",
            Pattern::new("^known-event$", RegexType::OsRegex),
        )
}

#[tokio::test]
async fn generated_rules_use_existing_upload_and_logtest_workflow() {
    let xml = RuleFile::new("wazuh_rs").rule(fixture()).to_xml().unwrap();
    let expected = xml.clone();
    let server = Server::start(move |request| match (request.method.as_str(), request.path.as_str()) {
        ("PUT", "/rules/files/custom.xml") => {
            assert_eq!(request.bytes, expected.as_bytes());
            assert_eq!(request.headers["content-type"], "application/octet-stream");
            assert_eq!(request.query["overwrite"], "false");
            Reply::json(200, batch(json!(["etc/rules/custom.xml"]), 1))
        }
        ("PUT", "/logtest") => Reply::json(200, json!({"data":{"output":{"rule":{"id":"110001","level":5}},"token":"session"},"error":0})),
        _ => panic!("unexpected request: {} {}", request.method, request.path),
    }).await;
    let manager = server.manager();
    assert!(
        manager
            .content(ContentKind::Rules)
            .put("custom.xml", &xml, false)
            .await
            .unwrap()
            .is_success()
    );
    let result = manager
        .detection()
        .logtest(
            r#"{"wazuh_rs_fixture":"known-event"}"#,
            "fixture",
            "syslog",
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        result.typed_output().unwrap().unwrap().rule.unwrap().level,
        Some(5)
    );
}

#[test]
fn serializes_explicit_engines_negation_parents_and_suppression() {
    let xml = RuleFile::new("custom")
        .group("json")
        .rule(fixture().program_name(Pattern::new("^app$", RegexType::OsMatch)))
        .rule(
            CustomRule::new(110002, 0, "Suppress 'allowed' > events.")
                .if_sid(110001)
                .if_sid(110003)
                .field(
                    "event.action",
                    Pattern::new(r"^allowed\s+event$", RegexType::Pcre2).negate(),
                )
                .list("event.user", "etc/lists/allowlist", ListLookup::NotMatchKey)
                .group("suppressed"),
        )
        .to_xml()
        .unwrap();
    assert!(xml.starts_with("<group name=\"custom,json,\">"));
    assert!(xml.contains("<if_sid>110001,110003</if_sid>"));
    assert!(xml.contains(
        r#"<field name="event.action" type="pcre2" negate="yes">^allowed\s+event$</field>"#
    ));
    assert!(xml.contains("lookup=\"not_match_key\""));
    assert!(xml.contains("Suppress 'allowed' > events."));
    assert!(xml.contains("<group>suppressed,</group>"));
    assert!(xml.find("id=\"110001\"").unwrap() < xml.find("id=\"110002\"").unwrap());
}

#[test]
fn rejects_invalid_rules_and_parser_ambiguities() {
    let bad = [
        CustomRule::new(99999, 5, "description").decoded_as("json"),
        CustomRule::new(120001, 5, "description").decoded_as("json"),
        CustomRule::new(110001, 17, "description").decoded_as("json"),
        CustomRule::new(110001, 5, " ").decoded_as("json"),
        CustomRule::new(110001, 5, "no selector"),
        fixture().if_sid(110001),
        fixture().if_sid(1000000),
        fixture().if_sid(0),
        fixture().decoded_as("json\" injected=\"yes"),
        fixture().group("a,b"),
        fixture().field("SRCIP", Pattern::new(".*", RegexType::Pcre2)),
        fixture().field("srcgeoip", Pattern::new(".*", RegexType::Pcre2)),
        fixture().field("x", Pattern::new("<injected/>", RegexType::Pcre2)),
        fixture().field("x", Pattern::new("a&b", RegexType::Pcre2)),
        fixture().field("x", Pattern::new("bad\0text", RegexType::Pcre2)),
        fixture().field("x", Pattern::new("trailing\\", RegexType::Pcre2)),
        fixture()
            .regex(Pattern::new("one", RegexType::OsRegex))
            .regex(Pattern::new("two", RegexType::Pcre2)),
        fixture().list("user", "etc/lists/../secret", ListLookup::MatchKey),
        fixture().list("user", "/etc/lists/list", ListLookup::MatchKey),
    ];
    for rule in bad {
        assert!(RuleFile::new("custom").rule(rule).to_xml().is_err());
    }
    assert!(RuleFile::new("custom").to_xml().is_err());
    assert!(
        RuleFile::new("custom")
            .rule(fixture())
            .rule(fixture())
            .to_xml()
            .is_err()
    );
    assert!(RuleFile::new("bad,group").rule(fixture()).to_xml().is_err());
    assert!(
        RuleFile::new("custom")
            .rule(CustomRule::new(110002, 0, "child").if_sid(110001))
            .rule(fixture())
            .to_xml()
            .is_err()
    );
    assert!(
        RuleFile::new("custom")
            .rule(CustomRule::new(110002, 5, "a".repeat(20480)).decoded_as("json"))
            .to_xml()
            .is_err()
    );
    for (id, level) in [(100000, 0), (120000, 16)] {
        assert!(
            RuleFile::new("custom")
                .rule(CustomRule::new(id, level, "boundary").decoded_as("json"))
                .to_xml()
                .is_ok()
        );
    }
}

#[test]
fn serializes_decoded_field_elements() {
    let xml = RuleFile::new("playground")
        .rule(
            CustomRule::new(
                100102,
                10,
                "deploy logged in from outside the staff network",
            )
            .if_sid(5715)
            .user(Pattern::new("^deploy$", RegexType::OsRegex))
            .srcip(IpMatch::new("10.20.0.0/16").negate()),
        )
        .rule(
            CustomRule::new(100101, 12, "UNION SELECT answered with 200")
                .if_sid(31106)
                .matches(Pattern::new("UNION", RegexType::OsMatch))
                .regex(Pattern::new(r"SELECT\s", RegexType::Pcre2))
                .url(Pattern::new("^/index.php", RegexType::OsRegex))
                .dstip(IpMatch::new("2001:db8::1")),
        )
        .to_xml()
        .unwrap();
    assert!(xml.contains(r#"<user type="osregex" negate="no">^deploy$</user>"#));
    assert!(xml.contains(r#"<srcip negate="yes">10.20.0.0/16</srcip>"#));
    assert!(xml.contains(r#"<match type="osmatch" negate="no">UNION</match>"#));
    assert!(xml.contains(r#"<regex type="pcre2" negate="no">SELECT\s</regex>"#));
    assert!(xml.contains(r#"<url type="osregex" negate="no">^/index.php</url>"#));
    assert!(xml.contains(r#"<dstip negate="no">2001:db8::1</dstip>"#));

    for (address, valid) in [
        ("203.0.113.7", true),
        ("10.20.0.0/16", true),
        ("10.20.0.0/33", false),
        ("2001:db8::/129", false),
        ("10.20.0.0/", false),
        ("staff-network", false),
    ] {
        let result = RuleFile::new("playground")
            .rule(
                CustomRule::new(100100, 5, "address check")
                    .if_sid(5715)
                    .srcip(IpMatch::new(address)),
            )
            .to_xml();
        assert_eq!(result.is_ok(), valid, "{address}");
    }
    let repeated = RuleFile::new("playground")
        .rule(
            CustomRule::new(100100, 5, "repeated")
                .srcip(IpMatch::new("192.0.2.1"))
                .srcip(IpMatch::new("192.0.2.2")),
        )
        .to_xml();
    assert!(repeated.is_err());
}
