mod common;

use common::{Reply, Server};
use serde_json::json;
use wazuh_rs::{
    Error, SecretString,
    indexer_security::{IndexPermission, RoleDefinition, RoleMappingDefinition, UserDefinition},
};

#[tokio::test]
async fn native_security_routes_separate_reads_from_full_replacements() {
    let server = Server::start(|request| {
        assert!(request.query.is_empty());
        assert!(request.authorization.starts_with("Basic "));
        let resource = request.path.split('/').nth(4).unwrap();
        if request.method == "PUT" {
            let expected = match resource {
                "internalusers" => json!({"password":"PASSWORD_SENTINEL", "backend_roles":[], "opendistro_security_roles":[], "attributes":{}}),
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
            "internalusers" => json!({"reader":{"backend_roles":[],"reserved":false,"static":false,"hash":"HASH_SENTINEL","attributes":{"secret":"ATTRIBUTE_SENTINEL"}}}),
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
    assert!(!format!("{user:?}").contains("SENTINEL"));
    let definition = UserDefinition::new(SecretString::new("PASSWORD_SENTINEL")).unwrap();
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
    assert_eq!(role.extra["description"], "retained");
    assert_eq!(
        role.definition.index_permissions[0].allowed_actions,
        ["read"]
    );
    security
        .put_role(
            "read-alerts",
            &RoleDefinition {
                index_permissions: vec![IndexPermission {
                    index_patterns: vec!["wazuh-alerts-*".into()],
                    allowed_actions: vec!["read".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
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
            &RoleMappingDefinition {
                users: vec!["reader".into()],
                ..Default::default()
            },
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
        Err(Error::Http { status: 403, .. })
    ));
    assert!(matches!(
        security.role("../admin").await,
        Err(Error::InvalidInput(_))
    ));
    assert!(
        security
            .put_role(
                "reader",
                &RoleDefinition {
                    index_permissions: vec![IndexPermission::default()],
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
    assert!(
        security
            .put_role(
                "reader",
                &RoleDefinition {
                    index_permissions: vec![IndexPermission {
                        index_patterns: vec!["*".into()],
                        allowed_actions: vec!["read".into()],
                        dls: "[]".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
    assert!(UserDefinition::new(SecretString::new("")).is_err());
    assert_eq!(server.requests().len(), 1);
}
