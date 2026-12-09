mod common;

use common::{Reply, Server};
use serde_json::json;
use wazuh_rs::{
    Error, SecretString, StatusCode,
    indexer_security::{IndexPermission, RoleDefinition, RoleMappingDefinition, UserDefinition},
};

#[tokio::test]
async fn retrieved_roles_and_mappings_keep_their_names_and_editable_settings() {
    let server = Server::start(|request| {
        let role = json!({"description":"alert readers","cluster_permissions":["cluster_composite_ops_ro"],"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"],"dls":"{\"term\":{\"agent.id\":\"001\"}}","fls":["agent.*"],"masked_fields":["data.secret"],"future":{"keep":true}}],"tenant_permissions":[]});
        let mapping = json!({"description":"soc analysts","backend_roles":["soc"],"and_backend_roles":[],"hosts":["127.0.0.1"],"users":["reader"]});
        let is_role = request.path.contains("/roles/") || request.path.ends_with("/roles");
        let mut definition = if is_role { role } else { mapping };
        if request.method == "PUT" {
            assert!(request.path.ends_with("/bound-name"));
            if is_role {
                definition["cluster_permissions"] = json!([]);
            } else {
                definition["users"] = json!(["reader","second"]);
            }
            assert_eq!(request.body, definition);
            Reply::json(200, json!({"status":"OK","message":"updated"}))
        } else {
            definition["reserved"] = json!(false);
            definition["hidden"] = json!(false);
            Reply::json(200, json!({"bound-name":definition}))
        }
    }).await;
    let client = server.indexer();
    let security = client.security();
    let role = security.role("bound-name").await.unwrap();
    let mut edit = role.edit().unwrap();
    assert_eq!(edit.role_name(), "bound-name");
    edit.definition.cluster_permissions.clear();
    security.edit_role(&edit).await.unwrap();
    let mapping = security
        .role_mappings()
        .await
        .unwrap()
        .remove("bound-name")
        .unwrap();
    let mut edit = mapping.edit().unwrap();
    assert_eq!(edit.mapping_name(), "bound-name");
    edit.definition.users.push("second".into());
    security.edit_role_mapping(&edit).await.unwrap();

    let mut invalid = role.edit().unwrap();
    invalid.definition.index_permissions[0]
        .extra
        .insert("allowed_actions".into(), json!(["all"]));
    assert!(security.edit_role(&invalid).await.is_err());
    assert_eq!(server.requests().len(), 4);
}

#[tokio::test]
async fn user_edits_keep_the_stored_password_unless_replaced() {
    let server = Server::start(|request| {
        if request.method == "GET" {
            return Reply::json(
                200,
                json!({"pg-bob":{"hash":"","backend_roles":["pg-vuln"],"opendistro_security_roles":[],
                    "attributes":{"team":"infra"},"description":"managed","reserved":false,"hidden":false,"static":false}}),
            );
        }
        Reply::json(200, json!({"status":"OK","message":"'pg-bob' updated."}))
    })
    .await;
    let client = server.indexer();
    let security = client.security();
    let user = security.user("pg-bob").await.unwrap();

    let mut edit = user.edit().unwrap();
    assert_eq!(edit.user_name(), "pg-bob");
    edit.definition = edit.definition.attribute("oncall", "weekends");
    security.edit_user(&edit).await.unwrap();

    let rotated = user
        .edit()
        .unwrap()
        .password(SecretString::new("PASSWORD_SENTINEL"));
    security.edit_user(&rotated).await.unwrap();

    let empty = user.edit().unwrap().password(SecretString::new(""));
    assert!(matches!(
        security.edit_user(&empty).await,
        Err(Error::InvalidInput {
            field: "password",
            ..
        })
    ));

    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    // OpenSearch keeps the existing hash when a PUT for an existing user
    // carries neither `password` nor `hash`.
    assert_eq!(
        requests[1].body,
        json!({"backend_roles":["pg-vuln"],"opendistro_security_roles":[],
            "attributes":{"oncall":"weekends","team":"infra"},"description":"managed"})
    );
    assert_eq!(requests[2].body["password"], "PASSWORD_SENTINEL");
    assert_eq!(requests[2].body["attributes"], json!({"team":"infra"}));
}

#[test]
fn definitions_compare_by_value() {
    let role = || {
        RoleDefinition::default()
            .index_permission(IndexPermission::new(["wazuh-alerts-*"], ["read"]))
            .description("managed")
    };
    assert_eq!(role(), role());
    assert_ne!(role(), role().cluster_permission("cluster_monitor"));
    assert_eq!(
        RoleMappingDefinition::default().user("pg-alice"),
        RoleMappingDefinition::default().user("pg-alice")
    );
}

#[tokio::test]
async fn native_security_routes_separate_reads_from_full_replacements() {
    let server = Server::start(|request| {
        assert!(request.query.is_empty());
        assert!(request.authorization.starts_with("Basic "));
        let resource = request.path.split('/').nth(4).unwrap();
        if request.method == "PUT" {
            let expected = match resource {
                "internalusers" => json!({"password":"PASSWORD_SENTINEL", "backend_roles":[], "opendistro_security_roles":[], "attributes":{}, "description":"reader"}),
                "roles" => json!({"cluster_permissions":[], "index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"],"fls":[],"masked_fields":[]}],"tenant_permissions":[]}),
                "rolesmapping" => json!({"backend_roles":[],"and_backend_roles":[],"hosts":[],"users":["reader"]}),
                _ => panic!("unexpected PUT"),
            };
            assert_eq!(request.body, expected);
            return Reply::json(201,json!({"status":"CREATED","message":"created"}));
        }
        if request.method == "DELETE" {
            return Reply::json(200,json!({"status":"OK","message":"deleted"}));
        }
        assert_eq!(request.method,"GET");
        Reply::json(200, match resource {
            "account" => json!({"user_name":"reader","roles":["read-alerts"],"backend_roles":[],"is_internal_user":true}),
            "internalusers" => json!({"reader":{"description":"reader","backend_roles":[],"reserved":false,"static":false,"hash":"HASH_SENTINEL","attributes":{"secret":"ATTRIBUTE_SENTINEL"}}}),
            "roles" => json!({"read-alerts":{"index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}],"reserved":false,"description":"retained"}}),
            "rolesmapping" => json!({"read-alerts":{"users":["reader"],"reserved":false,"extra":true}}),
            _ => panic!("unexpected GET"),
        })
    }).await;
    let client = server.indexer();
    let security = client.security();
    assert_eq!(security.account().await.unwrap().user_name, "reader");
    assert_eq!(security.users().await.unwrap().len(), 1);
    let user = security.user("reader").await.unwrap();
    assert_eq!(user.extra["hash"], "HASH_SENTINEL");
    assert_eq!(user.description.as_deref(), Some("reader"));
    assert!(!format!("{user:?}").contains("SENTINEL"));
    let mut definition = UserDefinition::new(SecretString::new("PASSWORD_SENTINEL")).unwrap();
    definition.description = Some("reader".into());
    assert!(!format!("{definition:?}").contains("PASSWORD_SENTINEL"));
    assert_eq!(
        security
            .put_user("reader", &definition)
            .await
            .unwrap()
            .status,
        "CREATED"
    );
    security.delete_user("reader").await.unwrap();
    assert_eq!(security.roles().await.unwrap().len(), 1);
    let role = security.role("read-alerts").await.unwrap();
    assert_eq!(role.definition.description.as_deref(), Some("retained"));
    assert_eq!(
        role.definition.index_permissions[0].allowed_actions,
        ["read"]
    );
    security
        .put_role(
            "read-alerts",
            &RoleDefinition::default()
                .index_permission(IndexPermission::new(["wazuh-alerts-*"], ["read"])),
        )
        .await
        .unwrap();
    security.delete_role("read-alerts").await.unwrap();
    assert_eq!(security.role_mappings().await.unwrap().len(), 1);
    assert_eq!(
        security
            .role_mapping("read-alerts")
            .await
            .unwrap()
            .definition
            .users,
        ["reader"]
    );
    security
        .put_role_mapping(
            "read-alerts",
            &RoleMappingDefinition::default().user("reader"),
        )
        .await
        .unwrap();
    security.delete_role_mapping("read-alerts").await.unwrap();
    assert_eq!(server.requests().len(), 13);
}

#[tokio::test]
async fn validation_and_permission_failures_do_not_become_empty_results() {
    let server = Server::start(|_| Reply::json(403, json!({"error":"forbidden"}))).await;
    let client = server.indexer();
    let security = client.security();
    assert!(matches!(
        security.users().await,
        Err(Error::Http {
            status: StatusCode::FORBIDDEN,
            ..
        })
    ));
    assert!(matches!(
        security.role("../admin").await,
        Err(Error::InvalidInput { field: "name", .. })
    ));
    assert!(
        security
            .put_role(
                "reader",
                &RoleDefinition::default().index_permission(IndexPermission::default())
            )
            .await
            .is_err()
    );
    assert!(
        security
            .put_role(
                "reader",
                &RoleDefinition::default()
                    .index_permission(IndexPermission::new(["*"], ["read"]).dls("[]"))
            )
            .await
            .is_err()
    );
    assert!(UserDefinition::new(SecretString::new("")).is_err());
    assert_eq!(server.requests().len(), 1);
}
