/// Return only static labels so traces never include caller-provided path segments.
pub(super) fn operation_name(path: &[&str]) -> &'static str {
    match path {
        ["_plugins", "_security", "api", "account"] => "/_plugins/_security/api/account",
        ["_plugins", "_security", "api", "internalusers"] => {
            "/_plugins/_security/api/internalusers"
        }
        ["_plugins", "_security", "api", "internalusers", _] => {
            "/_plugins/_security/api/internalusers/{name}"
        }
        ["_plugins", "_security", "api", "roles"] => "/_plugins/_security/api/roles",
        ["_plugins", "_security", "api", "roles", _] => "/_plugins/_security/api/roles/{name}",
        ["_plugins", "_security", "api", "rolesmapping"] => "/_plugins/_security/api/rolesmapping",
        ["_plugins", "_security", "api", "rolesmapping", _] => {
            "/_plugins/_security/api/rolesmapping/{name}"
        }
        ["_search", "scroll"] => "/_search/scroll",
        [_, "_search", "scroll"] => "/{index}/_search/scroll",
        [] => "/",
        [_, "_search"] => "/{index}/_search",
        _ => "raw",
    }
}

#[test]
fn typed_routes_have_operation_names() {
    crate::transport::assert_operation_names(
        include_str!("../../ci/indexer-security-contracts.json"),
        operation_name,
    );
}

#[test]
fn search_labels_hide_index_names() {
    assert_eq!(operation_name(&["agents", "_search"]), "/{index}/_search");
    assert_eq!(operation_name(&["_search", "scroll"]), "/_search/scroll");
    assert_eq!(operation_name(&["agents", "private"]), "raw");
}
