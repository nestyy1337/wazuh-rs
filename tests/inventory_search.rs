mod common;

use common::{Reply, Server, interval, search};
use serde_json::json;
use std::time::Duration;
use wazuh_rs::{
    AgentId, Error, IndexerAuth, IndexerClient, StatusCode,
    indexer::{
        Aggregation, AlertQuery, DateHistogramAggregation, Indicator, InventoryKind,
        InventoryQuery, SearchOptions, SortOrder, TermsAggregation, VulnerabilityQuery,
    },
    soc::{Evidence, HuntQuery, SocClient},
};

#[tokio::test]
async fn inventory_search_uses_each_mapping_and_retains_state_and_provenance() {
    let server = Server::start(|request| {
        assert_eq!(request.method, "POST");
        assert!(request.authorization.starts_with("Basic "));
        assert_eq!(request.query["allow_no_indices"], "false");
        assert_eq!(request.query["ignore_unavailable"], "false");
        assert_eq!(request.body["query"]["bool"]["filter"][0], json!({"term":{"agent.id":"001"}}));
        let field = if request.path.contains("processes") { "process.name" } else if request.path.contains("services") { "service.name" } else if request.path.contains("users") { "user.name" } else { "package.name" };
        assert_eq!(request.body["query"]["bool"]["filter"][1], json!({"term":{(field):"needle"}}));
        let source = json!({
            "agent":{"id":"001","host":{"ip":["192.0.2.1"]}},
            "package":{"name":"needle","installed":"2025-01-01T00:00:00Z","permissions":["tabs","storage"],"future":true},
            "process":{"name":"needle","pid":123,"parent":{"pid":1},"start":"2025-01-02T00:00:00Z","args":"--flag"},
            "service":{"name":"needle","enabled":"enabled"},
            "user":{"id":"0","name":"needle","groups":["root"],"last_login":"2025-01-03T00:00:00Z"},
            "browser":{"name":"chrome","profile":{"name":"Default","referenced":true}},
            "wazuh":{"cluster":{"name":"production"}},"collected_at":"2026-09-26T00:00:00Z"
        });
        Reply::json(200, search(json!([{"_index":"actual-index","_id":"document-1","_source":source}]), 2))
    }).await;
    for kind in [
        InventoryKind::Packages,
        InventoryKind::Processes,
        InventoryKind::Services,
        InventoryKind::Users,
        InventoryKind::BrowserExtensions,
    ] {
        let result = server
            .indexer()
            .search_inventory(
                &InventoryQuery::new(kind)
                    .agent(&AgentId::new("001").unwrap())
                    .name("needle"),
            )
            .await
            .unwrap();
        assert!(result.is_complete());
        assert!(result.is_truncated());
        let hit = &result.hits.hits[0];
        assert_eq!(hit.index, "actual-index");
        assert_eq!(hit.id, "document-1");
        assert_eq!(
            hit.source.package.as_ref().unwrap().installed.as_deref(),
            Some("2025-01-01T00:00:00Z")
        );
        assert_eq!(hit.source.package.as_ref().unwrap().extra["future"], true);
        assert_eq!(hit.source.extra["collected_at"], "2026-09-26T00:00:00Z");
        assert_eq!(
            hit.source.wazuh.as_ref().unwrap()["cluster"]["name"],
            "production"
        );
    }
    let paths: Vec<_> = server.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(paths.len(), 5);
    assert!(paths.contains(&"/wazuh-states-inventory-browser-extensions-*/_search".to_owned()));
}

#[tokio::test]
async fn shared_options_sort_and_decode_aggregations_without_hiding_limits() {
    let server = Server::start(|request| {
        assert_eq!(request.body["size"], 0);
        assert_eq!(request.body["sort"], json!([{"timestamp":{"order":"asc","missing":"_last"}}]));
        assert_eq!(request.body["aggs"]["agents"]["terms"], json!({"field":"agent.id","size":2,"show_term_doc_count_error":true}));
        assert_eq!(request.body["aggs"]["timeline"]["date_histogram"]["fixed_interval"], "1h");
        assert_eq!(request.body["aggs"]["timeline"]["date_histogram"].get("extended_bounds"), None);
        assert_eq!(
            request.body["aggs"]["gaps"]["date_histogram"],
            json!({"field":"timestamp","fixed_interval":"1h","min_doc_count":0,
                "extended_bounds":{"min":1_790_294_400_000_i64,"max":1_790_380_800_000_i64}})
        );
        assert_eq!(request.body["aggs"]["distinct"]["cardinality"]["field"], "agent.id");
        let mut response = search(json!([]), 9);
        response["aggregations"] = json!({
            "agents":{"buckets":[{"key":"001","doc_count":5,"doc_count_error_upper_bound":1,"nested":{"value":3},"descriptions":{"buckets":[{"key":"sshd: brute force","doc_count":5}],"sum_other_doc_count":0,"doc_count_error_upper_bound":0}}],"doc_count_error_upper_bound":1,"sum_other_doc_count":4},
            "timeline":{"buckets":[{"key":0,"key_as_string":"1970-01-01T00:00:00Z","doc_count":9}]},
            "distinct":{"value":3}
        });
        Reply::json(200, response)
    }).await;
    let client = server.indexer();
    let options = SearchOptions::new()
        .sort("timestamp", SortOrder::Asc)
        .aggregate("agents", Aggregation::terms("agent.id", 2))
        .aggregate("timeline", Aggregation::date_histogram("timestamp", "1h"))
        .aggregate(
            "gaps",
            Aggregation::date_histogram_over("timestamp", "1h", &interval()),
        )
        .aggregate(
            "distinct",
            Aggregation::Raw(json!({"cardinality":{"field":"agent.id"}})),
        )
        .aggregations_only();
    let result = client
        .search_alerts(&AlertQuery::new(interval()).options(options.clone()))
        .await
        .unwrap();
    let terms: TermsAggregation = result.aggregation("agents").unwrap();
    assert!(terms.has_more_values());
    assert!(!terms.is_complete());
    assert_eq!(terms.sum_other_doc_count, Some(4));
    assert_eq!(terms.buckets[0].extra["nested"]["value"], 3);
    let descriptions: TermsAggregation = terms.buckets[0].aggregation("descriptions").unwrap();
    assert_eq!(descriptions.buckets[0].key_str(), Some("sshd: brute force"));
    assert!(
        terms.buckets[0]
            .aggregation::<TermsAggregation>("absent")
            .is_err()
    );
    let timeline: DateHistogramAggregation = result.aggregation("timeline").unwrap();
    assert_eq!(timeline.buckets[0].key, 0);
    assert_eq!(result.aggregations["distinct"]["value"], 3);
    assert!(result.aggregation::<TermsAggregation>("missing").is_err());
    assert!(result.is_complete());
    assert!(result.is_truncated());
    client
        .search_vulnerabilities(&VulnerabilityQuery::new().options(options.clone()))
        .await
        .unwrap();
    client
        .search_inventory(&InventoryQuery::new(InventoryKind::Packages).options(options))
        .await
        .unwrap();
    let exact: TermsAggregation = serde_json::from_value(
        json!({"buckets":[],"sum_other_doc_count":0,"doc_count_error_upper_bound":0}),
    )
    .unwrap();
    assert!(exact.is_complete());
    let unknown: TermsAggregation = serde_json::from_value(json!({"buckets":[]})).unwrap();
    assert!(!unknown.is_complete());
    let top: TermsAggregation = serde_json::from_value(json!({"buckets":[{"key":"001","doc_count":5}],"sum_other_doc_count":7,"doc_count_error_upper_bound":0})).unwrap();
    assert!(top.has_more_values() && top.counts_exact());
    assert_eq!(top.buckets[0].key_str(), Some("001"));
}

#[tokio::test]
async fn inventory_scroll_honors_explicit_order_and_custom_index_then_cleans_up() {
    let server = Server::start(|request| {
        if request.method == "DELETE" {
            assert_eq!(request.body["scroll_id"], json!(["cursor"]));
            return Reply::json(200, json!({"succeeded":true}));
        }
        assert_eq!(request.path, "/tenant-inventory/_search");
        assert_eq!(request.body["sort"], json!([{"process.start":{"order":"desc","missing":"_last"}},{"agent.id":{"order":"asc","missing":"_last"}}]));
        assert_eq!(request.query["scroll"], "30s");
        let mut response = search(json!([{"_index":"tenant-inventory","_id":"one","sort":[42,"001"],"_source":{"process":{"start":"2026-09-26T00:00:00Z"}}}]), 1);
        response["_scroll_id"] = json!("cursor");
        Reply::json(200, response)
    }).await;
    let client = IndexerClient::builder(&server.url, IndexerAuth::basic("indexer", "secret"))
        .connection(common::options())
        .inventory_indices(InventoryKind::Processes, "tenant-inventory")
        .build()
        .unwrap();
    let query = InventoryQuery::new(InventoryKind::Processes).options(
        SearchOptions::new()
            .sort("process.start", SortOrder::Desc)
            .sort("agent.id", SortOrder::Asc),
    );
    let mut cursor = client
        .scroll_inventory(&query, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(
        cursor.next_page().await.unwrap().unwrap().hits.hits[0].sort,
        vec![json!(42), json!("001")]
    );
    cursor.close().await.unwrap();
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn invalid_searches_fail_before_io_and_missing_indices_remain_errors() {
    let server =
        Server::start(|_| Reply::json(404, json!({"error":{"type":"index_not_found_exception"}})))
            .await;
    let client = server.indexer();
    for options in [
        SearchOptions::new().sort("", SortOrder::Asc),
        SearchOptions::new().aggregate("", Aggregation::terms("agent.id", 1)),
        SearchOptions::new().aggregate("a", Aggregation::terms("agent.id", 0)),
        SearchOptions::new().aggregate("a", Aggregation::date_histogram("timestamp", "0h")),
        SearchOptions::new().aggregate("a", Aggregation::Raw(json!(false))),
    ] {
        assert!(
            client
                .search_inventory(&InventoryQuery::new(InventoryKind::Packages).options(options))
                .await
                .is_err()
        );
    }
    let query = InventoryQuery::new(InventoryKind::Packages)
        .options(SearchOptions::new().aggregate("agents", Aggregation::terms("agent.id", 10)));
    assert!(
        client
            .scroll_inventory(&query, Duration::from_secs(30))
            .await
            .is_err()
    );
    assert!(server.requests().is_empty());
    assert!(
        IndexerClient::builder(&server.url, IndexerAuth::basic("indexer", "secret"))
            .connection(common::options())
            .inventory_indices(InventoryKind::Packages, "../secret")
            .build()
            .is_err()
    );
    assert!(matches!(
        client
            .search_inventory(&InventoryQuery::new(InventoryKind::Packages))
            .await,
        Err(Error::Http {
            status: StatusCode::NOT_FOUND,
            ..
        })
    ));
}

#[tokio::test]
async fn inventory_hunt_retains_partial_search_and_groups_evidence_by_endpoint() {
    let server = Server::start(|_| {
        let mut response = search(json!([
            {"_index":"inventory","_id":"one","_source":{"agent":{"id":"001"},"package":{"name":"openssl"}}},
            {"_index":"inventory","_id":"two","_source":{}}
        ]), 3);
        response["timed_out"] = json!(true);
        response["aggregations"] = json!({"agents":{"buckets":[]}});
        Reply::json(200, response)
    }).await;
    let soc = SocClient::new("deployment-a", server.manager(), server.indexer()).unwrap();
    let report = soc
        .hunt(
            &HuntQuery::Inventory(InventoryQuery::new(InventoryKind::Packages).name("openssl")),
            2,
        )
        .await
        .unwrap();
    assert!(!report.complete);
    assert!(report.truncated);
    assert_eq!(report.endpoints[0].agent.deployment, "deployment-a");
    assert_eq!(report.unattributed.len(), 1);
    assert!(
        matches!(&report.endpoints[0].evidence[0], Evidence::Inventory(hit) if hit.id == "one")
    );
    assert_eq!(report.aggregations["agents"]["buckets"], json!([]));
    assert_eq!(report.query["inventory"], "packages");
    assert_eq!(report.query["search"], server.requests()[0].body);
}

#[tokio::test]
async fn final_inventory_hunt_page_still_omits_earlier_hits() {
    let server = Server::start(|request| {
        assert_eq!(request.body["from"], 2);
        assert_eq!(request.body["size"], 2);
        Reply::json(
            200,
            search(
                json!([
                    {"_index":"inventory","_id":"last","_source":{"agent":{"id":"001"}}}
                ]),
                3,
            ),
        )
    })
    .await;
    let soc = SocClient::new("deployment-a", server.manager(), server.indexer()).unwrap();
    let query = InventoryQuery::new(InventoryKind::Packages).options(SearchOptions::new().from(2));
    let report = soc.hunt(&HuntQuery::Inventory(query), 2).await.unwrap();

    assert!(report.complete);
    assert!(report.truncated);
    assert_eq!(report.total_hits, 3);
    assert_eq!(report.query["search"], server.requests()[0].body);
    assert_eq!(report.endpoints.len(), 1);
}

#[tokio::test]
async fn offset_pages_stay_within_the_hit_window_and_never_scroll() {
    let server = Server::start(|request| {
        assert_eq!(request.body["from"], 40);
        assert_eq!(request.body["size"], 20);
        Reply::json(200, search(json!([]), 45))
    })
    .await;
    let client = server.indexer();
    client
        .search_vulnerabilities(
            &VulnerabilityQuery::new()
                .page_size(20)
                .options(SearchOptions::new().from(40)),
        )
        .await
        .unwrap();
    assert!(
        client
            .search_alerts(
                &AlertQuery::new(interval())
                    .page_size(100)
                    .options(SearchOptions::new().from(9_901)),
            )
            .await
            .is_err()
    );
    let query = InventoryQuery::new(InventoryKind::Packages).options(SearchOptions::new().from(1));
    assert!(
        client
            .scroll_inventory(&query, Duration::from_secs(30))
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn search_after_pages_past_the_offset_window() {
    let server = Server::start(|request| {
        let after = request.body.get("search_after").cloned();
        assert_eq!(request.body.get("from"), None);
        assert_eq!(
            request.body["sort"],
            json!([{"timestamp":{"order":"asc","missing":"_last"}},{"id":{"order":"asc","missing":"_last"}}])
        );
        let hit = if after.is_none() {
            json!({"_id":"a1","_index":"alerts","_source":{"id":"1.1"},"sort":[1_790_294_400_000_i64,"1.1"]})
        } else {
            assert_eq!(after, Some(json!([1_790_294_400_000_i64, "1.1"])));
            json!({"_id":"a2","_index":"alerts","_source":{"id":"1.2"},"sort":[1_790_294_400_000_i64,"1.2"]})
        };
        Reply::json(200, search(json!([hit]), 20_000))
    })
    .await;
    let client = server.indexer();
    let ordered = || {
        SearchOptions::new()
            .sort("timestamp", SortOrder::Asc)
            .sort("id", SortOrder::Asc)
    };

    let first = client
        .search_alerts(&AlertQuery::new(interval()).page_size(1).options(ordered()))
        .await
        .unwrap();
    let last = first.hits.hits.last().unwrap().sort.clone();
    let second = client
        .search_alerts(
            &AlertQuery::new(interval())
                .page_size(1)
                .options(ordered().search_after(last)),
        )
        .await
        .unwrap();
    assert_eq!(second.hits.hits[0].id, "a2");

    let after = || vec![json!(1), json!("1.1")];
    for (options, field) in [
        (SearchOptions::new().search_after(after()), "search_after"),
        (
            SearchOptions::new()
                .sort("timestamp", SortOrder::Asc)
                .search_after(after()),
            "search_after",
        ),
        (ordered().from(10).search_after(after()), "from"),
    ] {
        let error = client
            .search_alerts(&AlertQuery::new(interval()).options(options))
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::InvalidInput { field: f, .. } if f == field),
            "{error:?}"
        );
    }
    assert!(
        client
            .scroll_alerts(
                &AlertQuery::new(interval()).options(ordered().search_after(after())),
                Duration::from_secs(60),
            )
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn sub_aggregations_build_and_decode_per_bucket() {
    let server = Server::start(|request| {
        assert_eq!(
            request.body["aggs"]["rules"],
            json!({"terms":{"field":"rule.id","size":10,"show_term_doc_count_error":true},
                "aggs":{"description":{"terms":{"field":"rule.description","size":1,"show_term_doc_count_error":true}}}})
        );
        assert_eq!(
            request.body["aggs"]["unique"]["aggs"]["per_hour"]["date_histogram"]["fixed_interval"],
            "1h"
        );
        let mut response = search(json!([]), 3);
        response["aggregations"] = json!({
            "rules":{"buckets":[{"key":"5763","doc_count":3,
                "description":{"buckets":[{"key":"sshd: brute force","doc_count":3}],"sum_other_doc_count":0,"doc_count_error_upper_bound":0}}],
                "sum_other_doc_count":0,"doc_count_error_upper_bound":0},
            "unique":{"value":1,"per_hour":{"buckets":[]}}
        });
        Reply::json(200, response)
    })
    .await;
    let client = server.indexer();
    let options = SearchOptions::new()
        .aggregate(
            "rules",
            Aggregation::terms("rule.id", 10)
                .with("description", Aggregation::terms("rule.description", 1)),
        )
        .aggregate(
            "unique",
            Aggregation::Raw(json!({"cardinality":{"field":"agent.id"}}))
                .with("per_hour", Aggregation::date_histogram("timestamp", "1h")),
        )
        .aggregations_only();
    let result = client
        .search_alerts(&AlertQuery::new(interval()).options(options))
        .await
        .unwrap();
    let rules: TermsAggregation = result.aggregation("rules").unwrap();
    let description: TermsAggregation = rules.buckets[0].aggregation("description").unwrap();
    assert_eq!(description.buckets[0].key_str(), Some("sshd: brute force"));

    for aggregation in [
        Aggregation::terms("rule.id", 10).with("bad", Aggregation::terms("rule.id", 0)),
        Aggregation::Raw(json!({"cardinality":{"field":"agent.id"}}))
            .with("bad", Aggregation::date_histogram("timestamp", "1y")),
    ] {
        let error = client
            .search_alerts(
                &AlertQuery::new(interval())
                    .options(SearchOptions::new().aggregate("x", aggregation)),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::InvalidInput { .. }), "{error:?}");
    }
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn every_state_index_has_a_name_field_and_typed_documents() {
    let host = json!({
        "hostname":"web-1","architecture":"x86_64","serial_number":"SN-1","mac":"00:11:22:33:44:55",
        "os":{"name":"Ubuntu","version":"22.04","platform":"ubuntu","kernel":{"release":"6.12"}},
        "cpu":{"cores":4},"memory":{"total":1024},"network":{"egress":{"queue":0}},"ip":["192.0.2.1"]
    });
    let source = json!({
        "agent":{"id":"001"},"host":host,
        "source":{"ip":"0.0.0.0","port":4444},"destination":{"ip":"198.51.100.9","port":0},
        "network":{"transport":"tcp","ip":"192.0.2.1","dhcp":true,"metric":100,"gateway":"192.0.2.254"},
        "interface":{"name":"eth0","state":"listening","mtu":1500},
        "process":{"name":"nc","pid":7},
        "package":{"hotfix":{"name":"KB5031356"}},
        "group":{"name":"wheel","users":["root"]},
        "file":{"path":"/usr/bin/nc","hash":{"sha256":"ab"},"inode":"99"}
    });
    let server = Server::start(move |_| {
        Reply::json(
            200,
            search(json!([{"_index":"i","_id":"1","_source":source}]), 1),
        )
    })
    .await;
    let client = server.indexer();

    for (kind, index, field) in [
        (InventoryKind::Ports, "inventory-ports", "process.name"),
        (
            InventoryKind::Hotfixes,
            "inventory-hotfixes",
            "package.hotfix.name",
        ),
        (InventoryKind::System, "inventory-system", "host.hostname"),
        (
            InventoryKind::Networks,
            "inventory-networks",
            "interface.name",
        ),
        (
            InventoryKind::Interfaces,
            "inventory-interfaces",
            "interface.name",
        ),
        (
            InventoryKind::Protocols,
            "inventory-protocols",
            "interface.name",
        ),
        (
            InventoryKind::Hardware,
            "inventory-hardware",
            "host.serial_number",
        ),
        (InventoryKind::Groups, "inventory-groups", "group.name"),
    ] {
        let query = InventoryQuery::new(kind).name("needle");
        let result = client.search_inventory(&query).await.unwrap();

        let request = server.requests().pop().unwrap();
        assert_eq!(request.path, format!("/wazuh-states-{index}-*/_search"));
        assert_eq!(
            request.body["query"]["bool"]["filter"],
            json!([{"term":{(field):"needle"}}])
        );

        let document = &result.hits.hits[0].source;
        assert!(document.extra.is_empty(), "{:?}", document.extra);
        assert_eq!(document.source.as_ref().unwrap().port, Some(4444));
        assert_eq!(document.interface.as_ref().unwrap().mtu, Some(1500));
        let hash = document.file.as_ref().unwrap().hash.as_ref().unwrap();
        assert_eq!(hash.sha256.as_deref(), Some("ab"));
        let host = document.host.as_ref().unwrap();
        assert_eq!(
            host.os.as_ref().unwrap().platform.as_deref(),
            Some("ubuntu")
        );
    }
}

#[tokio::test]
async fn state_indicators_use_the_fields_of_each_kind_and_reject_others() {
    let server = Server::start(|_| Reply::json(200, search(json!([]), 0))).await;
    let client = server.indexer();
    let hash = |length: usize| Indicator::file_hash("AB".repeat(length / 2)).unwrap();
    let ip = Indicator::Ip("198.51.100.9".parse().unwrap());
    let user = Indicator::User("mallory".into());

    for (kind, indicator, fields) in [
        (
            InventoryKind::BrowserExtensions,
            hash(64),
            vec!["file.hash.sha256"],
        ),
        (
            InventoryKind::Ports,
            ip.clone(),
            vec!["source.ip", "destination.ip"],
        ),
        (InventoryKind::Networks, ip.clone(), vec!["network.ip"]),
        (InventoryKind::Users, user.clone(), vec!["user.name"]),
        (InventoryKind::Groups, user.clone(), vec!["group.users"]),
    ] {
        let query = InventoryQuery::new(kind).indicator(&indicator);
        client.search_inventory(&query).await.unwrap();

        let filter = server.requests().pop().unwrap().body["query"]["bool"]["filter"][0].clone();
        assert_eq!(filter["bool"]["minimum_should_match"], 1);
        let should = filter["bool"]["should"].as_array().unwrap();
        let actual: Vec<_> = should
            .iter()
            .map(|term| {
                term["term"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .next()
                    .unwrap()
                    .as_str()
            })
            .collect();
        assert_eq!(actual, fields);
        if let Indicator::FileHash(_) = indicator {
            assert!(
                should[0]["term"][fields[0]]
                    .as_str()
                    .unwrap()
                    .starts_with("abab")
            );
        }
    }

    let sent = server.requests().len();
    for (kind, indicator) in [
        (InventoryKind::BrowserExtensions, hash(32)),
        (InventoryKind::Hardware, ip),
        (InventoryKind::Packages, user),
    ] {
        assert!(matches!(
            client
                .search_inventory(&InventoryQuery::new(kind).indicator(&indicator))
                .await,
            Err(Error::InvalidInput {
                field: "indicator",
                ..
            })
        ));
    }
    assert_eq!(server.requests().len(), sent);
}
