mod common;

use common::{Reply, Server, batch};
use serde_json::json;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use wazuh_rs::{
    Error, ManagerAuth, ManagerClient, Query, SecretString, StatusCode,
    security::{Effect, Policy, PolicyDefinition, RbacMode, SecurityConfiguration, SecurityId},
};

fn id(value: u64) -> SecurityId {
    SecurityId::new(value).unwrap()
}
fn policy() -> PolicyDefinition {
    PolicyDefinition::new(Effect::Allow, ["agent:read"], ["agent:id:001"]).unwrap()
}

#[tokio::test]
async fn retrieved_edits_bind_identity_and_preserve_writable_state() {
    let server = Server::start(|request| {
        let (id, payload) = if request.path.starts_with("/security/policies") {
            (102, json!({"actions":["agent:read"],"resources":["agent:id:001"],"effect":"allow","future":{"kept":true}}))
        } else {
            (103, json!({"MATCH":{"username":"RULE_SENTINEL"},"future":true}))
        };
        let key = if id == 102 { "policy" } else { "rule" };
        if request.method == "PUT" {
            assert!(request.path.ends_with(&format!("/{id}")));
            assert_eq!(request.body, json!({"name":"renamed",key:payload}));
        } else {
            assert_eq!(request.method, "GET");
        }
        Reply::json(200, batch(json!([{"id":id,"name":"original",key:payload,"roles":[999],"metadata":"omit"}]), 1))
    }).await;
    let client = server.manager();
    let security = client.security();
    let policy = security
        .policies(&Query::new())
        .await
        .unwrap()
        .affected_items
        .remove(0);
    security
        .edit_policy(&policy.edit().name("renamed"))
        .await
        .unwrap();
    let rule = security
        .mapping_rules(&Query::new())
        .await
        .unwrap()
        .affected_items
        .remove(0);
    let edit = rule.edit().name("renamed");
    assert!(!format!("{edit:?}").contains("RULE_SENTINEL"));
    security.edit_mapping_rule(&edit).await.unwrap();

    let invalid = policy.edit().actions(Vec::<String>::new());
    assert!(matches!(
        security.edit_policy(&invalid).await,
        Err(Error::InvalidInput {
            field: "policy",
            ..
        })
    ));
    let malformed: Policy = serde_json::from_value(
        json!({"id":104,"name":"malformed","policy":{"actions":"agent:read","effect":"allow"}}),
    )
    .unwrap();
    assert!(matches!(
        security.edit_policy(&malformed.edit()).await,
        Err(Error::InvalidInput {
            field: "policy",
            ..
        })
    ));
    assert!(
        security
            .edit_mapping_rule(&rule.edit().rule(json!({})))
            .await
            .is_err()
    );
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn current_identity_and_privilege_discovery_keep_native_shapes() {
    let server=Server::start(|request| {
        assert_eq!(request.method,"GET");
        match request.path.as_str() {
            "/security/users/me" => Reply::json(200,batch(json!([{"id":100,"username":"reader","roles":[{"id":101,"name":"agent-reader","policies":[{"id":102,"name":"read-agent","policy":{"actions":["agent:read"],"resources":["agent:id:001"],"effect":"allow"}}],"rules":[{"id":103,"name":"map-reader","rule":{"FIND":{"username":"reader"}}}],"future":true}]}]),1)),
            "/security/users/me/policies" => Reply::json(200,json!({"error":0,"data":{"rbac_mode":"white","agent:read":{"agent:id:001":"allow"},"security:read":{"*:*:*":"deny"}}})),
            "/security/actions" => { assert_eq!(request.query["endpoint"],"GET /agents"); Reply::json(200,json!({"error":0,"data":{"agent:read":{"description":"read agents","resources":["agent:id"],"related_endpoints":["GET /agents"],"example":{"effect":"allow"},"future":true}}})) },
            "/security/resources" => { assert_eq!(request.query["resource"],"agent:id"); Reply::json(200,json!({"error":0,"data":{"agent:id":{"description":"agent identifiers","future":true}}})) },
            _ => panic!("unexpected route"),
        }
    }).await;
    let client = server.manager();
    let security = client.security();
    let user = security
        .current_user()
        .await
        .unwrap()
        .affected_items
        .remove(0);
    let role = &user.roles[0];
    assert_eq!(role.policies[0].id.get(), 102);
    assert_eq!(role.rules[0].id.get(), 103);
    assert_eq!(role.rules[0].rule["FIND"]["username"], "reader");
    assert_eq!(role.extra["future"], true);
    let policies = security.effective_policies().await.unwrap();
    assert_eq!(policies.rbac_mode, "white");
    assert!(matches!(
        policies.actions["agent:read"]["agent:id:001"],
        Effect::Allow
    ));
    assert_eq!(
        security.actions(Some("GET /agents")).await.unwrap()["agent:read"].extra["future"],
        true
    );
    assert_eq!(
        security.resources(Some("agent:id")).await.unwrap()["agent:id"].description,
        "agent identifiers"
    );
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn users_roles_policies_and_mapping_rules_follow_native_contracts() {
    let server=Server::start(|request| {
        let route=request.path.split('/').nth(2).unwrap();
        match route {
            "users" => {
                match request.method.as_str() {
                    "POST" => { assert_eq!(request.body,json!({"username":"fixture-user","password":"PASSWORD_SENTINEL"})); }
                    "PUT" => { assert_eq!(request.path,"/security/users/100"); assert_eq!(request.body,json!({"password":"PASSWORD_SENTINEL"})); }
                    "DELETE" => { assert_eq!(request.query["user_ids"],"100"); }
                    "GET" => { assert_eq!(request.query["limit"],"500"); }
                    _ => panic!("unexpected request"),
                }
                Reply::json(200,batch(json!([{"id":100,"username":"fixture-user","roles":[],"unknown":"PASSWORD_SENTINEL"}]),1))
            }
            "roles" => {
                match request.method.as_str() {
                    "POST" => assert_eq!(request.body,json!({"name":"fixture-role"})),
                    "PUT" => { assert_eq!(request.path,"/security/roles/101"); assert_eq!(request.body,json!({"name":"renamed-role"})); }
                    "DELETE" => assert_eq!(request.query["role_ids"],"101"),
                    "GET" => {},
                    _ => panic!("unexpected request"),
                }
                Reply::json(200,batch(json!([{"id":101,"name":"fixture-role","policies":[],"users":[],"rules":[],"unknown":true}]),1))
            }
            "policies" => {
                match request.method.as_str() {
                    "POST"|"PUT" => {
                        assert_eq!(request.body,json!({"name":"fixture-policy","policy":{"actions":["agent:read"],"resources":["agent:id:001"],"effect":"allow"}}));
                        if request.method=="PUT" { assert_eq!(request.path,"/security/policies/102"); }
                    }
                    "DELETE" => assert_eq!(request.query["policy_ids"],"102"),
                    "GET" => {},
                    _ => panic!("unexpected request"),
                }
                Reply::json(200,batch(json!([{"id":102,"name":"fixture-policy","policy":{"actions":["agent:read"],"resources":["agent:id:001"],"effect":"allow"},"roles":[],"unknown":true}]),1))
            }
            "rules" => {
                match request.method.as_str() {
                    "POST"|"PUT" => {
                        assert_eq!(request.body,json!({"name":"fixture-mapping","rule":{"MATCH":{"username":"fixture-user"}}}));
                        if request.method=="PUT" { assert_eq!(request.path,"/security/rules/103"); }
                    }
                    "DELETE" => assert_eq!(request.query["rule_ids"],"103"),
                    "GET" => {},
                    _ => panic!("unexpected request"),
                }
                Reply::json(200,batch(json!([{"id":103,"name":"fixture-mapping","rule":{"MATCH":{"username":"fixture-user"}},"roles":[],"unknown":true}]),1))
            }
            _ => panic!("unexpected route"),
        }
    }).await;
    let client = server.manager();
    let security = client.security();
    let password = SecretString::new("PASSWORD_SENTINEL");
    let created = security
        .create_user("fixture-user", &password)
        .await
        .unwrap();
    assert!(!format!("{:?}", created.affected_items[0]).contains("PASSWORD_SENTINEL"));
    assert_eq!(
        created.affected_items[0].extra["unknown"],
        "PASSWORD_SENTINEL"
    );
    security.users(&Query::new()).await.unwrap();
    security.change_password(id(100), &password).await.unwrap();
    security.delete_users(&[id(100)]).await.unwrap();
    security.create_role("fixture-role").await.unwrap();
    security.roles(&Query::new()).await.unwrap();
    security.rename_role(id(101), "renamed-role").await.unwrap();
    security.delete_roles(&[id(101)]).await.unwrap();
    security
        .create_policy("fixture-policy", &policy())
        .await
        .unwrap();
    security.policies(&Query::new()).await.unwrap();
    security
        .replace_policy(id(102), "fixture-policy", &policy())
        .await
        .unwrap();
    security.delete_policies(&[id(102)]).await.unwrap();
    let rule = json!({"MATCH":{"username":"fixture-user"}});
    security
        .create_mapping_rule("fixture-mapping", &rule)
        .await
        .unwrap();
    security.mapping_rules(&Query::new()).await.unwrap();
    security
        .replace_mapping_rule(id(103), "fixture-mapping", &rule)
        .await
        .unwrap();
    security.delete_mapping_rules(&[id(103)]).await.unwrap();
    assert_eq!(server.requests().len(), 16);
}

#[tokio::test]
async fn assignments_have_explicit_nonempty_ids_and_no_response_metadata_in_bodies() {
    let server = Server::start(|request| {
        assert_eq!(request.bytes, b"");
        assert!(matches!(request.method.as_str(), "POST" | "DELETE"));
        match request.path.as_str() {
            "/security/users/100/roles" => {
                assert_eq!(request.query["role_ids"], "101,102");
                Reply::json(
                    200,
                    batch(
                        json!([{"id":100,"username":"fixture-user","roles":[101,102]}]),
                        1,
                    ),
                )
            }
            "/security/roles/101/policies" => {
                assert_eq!(request.query["policy_ids"], "103");
                Reply::json(
                    200,
                    batch(
                        json!([{"id":101,"name":"fixture-role","policies":[103]}]),
                        1,
                    ),
                )
            }
            "/security/roles/101/rules" => {
                assert_eq!(request.query["rule_ids"], "104");
                Reply::json(
                    200,
                    batch(json!([{"id":101,"name":"fixture-role","rules":[104]}]), 1),
                )
            }
            _ => panic!("unexpected route"),
        }
    })
    .await;
    let client = server.manager();
    let security = client.security();
    security
        .assign_roles(id(100), &[id(101), id(102)])
        .await
        .unwrap();
    security
        .remove_roles(id(100), &[id(101), id(102)])
        .await
        .unwrap();
    security.assign_policies(id(101), &[id(103)]).await.unwrap();
    security.remove_policies(id(101), &[id(103)]).await.unwrap();
    security
        .assign_mapping_rules(id(101), &[id(104)])
        .await
        .unwrap();
    security
        .remove_mapping_rules(id(101), &[id(104)])
        .await
        .unwrap();
    assert!(security.assign_roles(id(100), &[]).await.is_err());
    assert!(security.delete_roles(&[]).await.is_err());
    assert!(security.delete_users(&[]).await.is_err());
    assert!(security.delete_policies(&[]).await.is_err());
    assert!(security.delete_mapping_rules(&[]).await.is_err());
    assert!(
        security
            .create_mapping_rule("fixture-mapping", &json!([]))
            .await
            .is_err()
    );
    assert!(
        security
            .create_user("", &SecretString::new("password"))
            .await
            .is_err()
    );
    assert!(PolicyDefinition::new(Effect::Deny, Vec::<String>::new(), ["agent:id:001"]).is_err());
    assert_eq!(server.requests().len(), 6);
}

#[tokio::test]
async fn denied_administration_remains_an_error() {
    let server = Server::start(|_| Reply::json(403, json!({"detail":"forbidden"}))).await;
    assert!(matches!(
        server
            .manager()
            .security()
            .create_role("fixture-role")
            .await,
        Err(Error::Http {
            status: StatusCode::FORBIDDEN,
            ..
        })
    ));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn token_control_and_login_settings_use_native_routes() {
    let server = Server::start(|request| {
        match (request.method.as_str(), request.path.as_str()) {
            ("DELETE", "/security/user/authenticate") => Reply::json(
                200,
                json!({"message":"User soc was successfully logged out","error":0}),
            ),
            ("PUT", "/security/user/revoke") => {
                // The manager rejects any parameter on this route.
                assert!(request.query.is_empty());
                Reply::json(
                    200,
                    json!({"message":"Tokens were successfully revoked","error":0}),
                )
            }
            ("PUT", "/security/users/100/run_as") => {
                let allowed = match request.query["allow_run_as"].as_str() {
                    "true" => true,
                    "false" => false,
                    other => panic!("unexpected allow_run_as: {other}"),
                };
                Reply::json(
                    200,
                    batch(
                        json!([{"id":100,"username":"gateway","allow_run_as":allowed,"roles":[]}]),
                        1,
                    ),
                )
            }
            ("GET", "/security/config") => Reply::json(
                200,
                json!({"error":0,"data":{"auth_token_exp_timeout":900,"rbac_mode":"black"}}),
            ),
            ("PUT", "/security/config") => {
                assert_eq!(
                    request.body,
                    json!({"auth_token_exp_timeout":300,"rbac_mode":"black"})
                );
                Reply::json(
                    200,
                    json!({"message":"Configuration was successfully updated","error":0}),
                )
            }
            ("DELETE", "/security/config") => Reply::json(
                200,
                json!({"message":"Configuration was successfully updated","error":0}),
            ),
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager();
    let security = client.security();

    security.log_out().await.unwrap();
    security.revoke_all_tokens().await.unwrap();
    let user = security.set_run_as(id(100), true).await.unwrap();
    assert_eq!(user.affected_items[0].allow_run_as, Some(true));
    let user = security.set_run_as(id(100), false).await.unwrap();
    assert_eq!(user.affected_items[0].allow_run_as, Some(false));

    // Changing one setting must not reset the other.
    let mut settings = security.configuration().await.unwrap();
    assert_eq!(settings, SecurityConfiguration::new(900, RbacMode::Black));
    settings.auth_token_exp_timeout = 300;
    security.replace_configuration(&settings).await.unwrap();
    security.reset_configuration().await.unwrap();
    assert_eq!(server.requests().len(), 7);

    settings.auth_token_exp_timeout = 29;
    assert!(matches!(
        security.replace_configuration(&settings).await,
        Err(Error::InvalidInput {
            field: "auth_token_exp_timeout",
            ..
        })
    ));
    assert_eq!(server.requests().len(), 7);
}

#[tokio::test]
async fn run_as_logs_in_with_the_context_and_renews_a_rejected_token() {
    let context = json!({"name":"CONTEXT_SENTINEL","groups":["soc-l1"]});
    let expected = context.clone();
    let logins = AtomicUsize::new(0);
    let server = Server::start(move |request| {
        if request.path == "/security/user/authenticate/run_as" {
            assert_eq!(request.method, "POST");
            assert!(request.authorization.starts_with("Basic "));
            assert_eq!(request.body, expected);
            let token = format!("token-{}", logins.fetch_add(1, Ordering::SeqCst));
            return Reply::json(200, json!({"data":{"token":token},"error":0}));
        }
        assert_eq!(request.path, "/agents");
        if request.authorization == "Bearer token-0" {
            return Reply::json(
                401,
                json!({"title":"Unauthorized","detail":"Invalid token"}),
            );
        }
        assert_eq!(request.authorization, "Bearer token-1");
        Reply::json(200, batch(json!([]), 0))
    })
    .await;

    let auth = ManagerAuth::run_as("gateway", "PASSWORD_SENTINEL", context);
    let printed = format!("{auth:?}");
    assert!(printed.contains("gateway"));
    assert!(!printed.contains("SENTINEL"));
    let client = server.manager_auth(auth);

    client.agents().list(&Query::new()).await.unwrap();
    let paths: Vec<_> = server.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        [
            "/security/user/authenticate/run_as",
            "/agents",
            "/security/user/authenticate/run_as",
            "/agents"
        ]
    );

    // The manager treats an empty context as absent and grants the account's own roles.
    // It also drops null values first, such as an absent `Option`.
    for context in [
        json!({}),
        json!(null),
        json!(["soc-l1"]),
        json!({"name":null,"groups":null}),
    ] {
        assert!(matches!(
            ManagerClient::new(
                "https://localhost",
                ManagerAuth::run_as("gateway", "secret", context)
            ),
            Err(Error::InvalidInput {
                field: "context",
                ..
            })
        ));
    }
}

#[tokio::test]
async fn logging_out_drops_the_cached_token_even_if_the_manager_still_accepts_it() {
    let logins = AtomicUsize::new(0);
    let server = Server::start(move |request| {
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/security/user/authenticate") => {
                let token = format!("token-{}", logins.fetch_add(1, Ordering::SeqCst));
                Reply::json(200, json!({"data":{"token":token},"error":0}))
            }
            ("DELETE", "/security/user/authenticate") => {
                assert_eq!(request.authorization, "Bearer token-0");
                Reply::json(200, json!({"message":"User was logged out","error":0}))
            }
            // Before 4.14.8 a user without roles is not logged out.
            ("GET", "/agents") => Reply::json(200, batch(json!([]), 0)),
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager_auth(ManagerAuth::credentials("gateway", "secret"));
    let clone = client.clone();

    client.agents().list(&Query::new()).await.unwrap();
    client.security().log_out().await.unwrap();
    clone.agents().list(&Query::new()).await.unwrap();
    client.agents().list(&Query::new()).await.unwrap();

    let used: Vec<_> = server
        .requests()
        .into_iter()
        .filter(|request| request.path == "/agents")
        .map(|request| request.authorization)
        .collect();
    assert_eq!(used, ["Bearer token-0", "Bearer token-1", "Bearer token-1"]);
}

#[tokio::test]
async fn logging_out_does_not_wait_for_the_login_of_a_clone() {
    let logins = AtomicUsize::new(0);
    let server = Server::start(move |request| {
        match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/security/user/authenticate") => {
                let login = logins.fetch_add(1, Ordering::SeqCst);
                let reply = json!({"data":{"token":format!("token-{login}")},"error":0});
                // Only the login of the clone is slow.
                let delay = Duration::from_millis(if login == 1 { 1_500 } else { 0 });
                Reply::json(200, reply).delay(delay)
            }
            ("DELETE", "/security/user/authenticate") => {
                Reply::json(200, json!({"message":"User was logged out","error":0}))
                    .delay(Duration::from_millis(400))
            }
            ("GET", "/agents") if request.authorization == "Bearer token-0" => {
                Reply::json(401, json!({"title":"Unauthorized"}))
            }
            ("GET", "/agents" | "/groups") => Reply::json(200, batch(json!([]), 0)),
            _ => panic!("unexpected request"),
        }
    })
    .await;
    let client = server.manager_auth(ManagerAuth::credentials("gateway", "secret"));
    client.agents().groups(&Query::new()).await.unwrap();

    // The clone is rejected and logs in again while the logout is on its way.
    let clone = client.clone();
    let started = Instant::now();
    let (elapsed, listed) = tokio::join!(
        async {
            client.security().log_out().await.unwrap();
            started.elapsed()
        },
        async { clone.agents().list(&Query::new()).await },
    );
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    listed.unwrap();

    // The token of that login may be older than the logout, so it is not reused.
    client.agents().list(&Query::new()).await.unwrap();
    assert_eq!(
        server.requests().last().unwrap().authorization,
        "Bearer token-2"
    );
}
