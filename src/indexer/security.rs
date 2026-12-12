//! Indexer `OpenSearch` Security administration, independent of manager RBAC.

use crate::{
    Error, IndexerClient, Method, Result, SecretString, error::Deferred, protocol::to_json,
    transport::segment,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct User {
    #[serde(skip)]
    name: Option<String>,
    #[serde(default)]
    pub backend_roles: Vec<String>,
    #[serde(default)]
    pub opendistro_security_roles: Vec<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub reserved: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, rename = "static")]
    pub static_: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("backend_roles", &self.backend_roles)
            .field("opendistro_security_roles", &self.opendistro_security_roles)
            .field("reserved", &self.reserved)
            .field("hidden", &self.hidden)
            .finish_non_exhaustive()
    }
}

/// PUT replaces a user's writable configuration. Read metadata and hashes are
/// deliberately excluded from this request type. Without a password, which
/// only [`User::edit`] produces, the indexer keeps the user's existing hash.
#[derive(Clone)]
#[non_exhaustive]
#[must_use]
pub struct UserDefinition {
    password: Option<SecretString>,
    pub backend_roles: Vec<String>,
    pub opendistro_security_roles: Vec<String>,
    pub attributes: BTreeMap<String, String>,
    pub description: Option<String>,
}

impl UserDefinition {
    pub fn new(password: SecretString) -> Result<Self> {
        password_valid(&password)?;
        Ok(Self {
            password: Some(password),
            backend_roles: Vec::new(),
            opendistro_security_roles: Vec::new(),
            attributes: BTreeMap::new(),
            description: None,
        })
    }

    /// Adds a backend role, which role mappings can match.
    pub fn backend_role(mut self, role: impl Into<String>) -> Self {
        self.backend_roles.push(role.into());
        self
    }

    /// Grants a security role directly, without a role mapping.
    pub fn security_role(mut self, role: impl Into<String>) -> Self {
        self.opendistro_security_roles.push(role.into());
        self
    }

    pub fn attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Writable settings of an existing internal user. The password stays as it
/// is unless [`UserEdit::password`] replaces it. PUT has no atomic
/// concurrency check.
#[derive(Clone)]
#[non_exhaustive]
pub struct UserEdit {
    name: String,
    pub definition: UserDefinition,
    invalid: Deferred,
}

impl User {
    /// Copies writable settings from a user fetched by name or through the user list.
    ///
    /// The PUT body omits both password and hash by default, so the indexer
    /// keeps the stored hash. Use [`UserEdit::password`] to change it.
    pub fn edit(&self) -> Result<UserEdit> {
        Ok(UserEdit {
            name: self.name.clone().ok_or(Error::invalid(
                "user",
                "fetch the named user before editing it",
            ))?,
            definition: UserDefinition {
                password: None,
                backend_roles: self.backend_roles.clone(),
                opendistro_security_roles: self.opendistro_security_roles.clone(),
                attributes: self.attributes.clone(),
                description: self.description.clone(),
            },
            invalid: Deferred::default(),
        })
    }
}

impl UserEdit {
    pub fn user_name(&self) -> &str {
        &self.name
    }

    /// Replaces the password. An empty password fails the edit when it is sent.
    #[must_use]
    pub fn password(mut self, password: SecretString) -> Self {
        if self.invalid.record(password_valid(&password)).is_some() {
            self.definition.password = Some(password);
        }
        self
    }
}

impl fmt::Debug for UserEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserEdit")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn password_valid(password: &SecretString) -> Result<()> {
    if password.expose_secret().is_empty() {
        return Err(Error::invalid("password", "cannot be empty"));
    }
    Ok(())
}

impl fmt::Debug for UserDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserDefinition").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[must_use]
pub struct IndexPermission {
    pub index_patterns: Vec<String>,
    pub allowed_actions: Vec<String>,
    /// Document-level query encoded as JSON text. An empty string omits the restriction.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dls: String,
    #[serde(default)]
    pub fls: Vec<String>,
    #[serde(default)]
    pub masked_fields: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl IndexPermission {
    /// Grants `allowed_actions` on indices matching `index_patterns`, without
    /// document- or field-level restrictions.
    pub fn new(
        index_patterns: impl IntoIterator<Item = impl Into<String>>,
        allowed_actions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            index_patterns: index_patterns.into_iter().map(Into::into).collect(),
            allowed_actions: allowed_actions.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// A document-level security query, as JSON text.
    pub fn dls(mut self, query: impl Into<String>) -> Self {
        self.dls = query.into();
        self
    }

    /// Replaces the field-level security list rather than appending to it.
    pub fn fls(mut self, fields: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.fls = fields.into_iter().map(Into::into).collect();
        self
    }

    pub fn masked_fields(mut self, fields: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.masked_fields = fields.into_iter().map(Into::into).collect();
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[must_use]
pub struct TenantPermission {
    pub tenant_patterns: Vec<String>,
    pub allowed_actions: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl TenantPermission {
    pub fn new(
        tenant_patterns: impl IntoIterator<Item = impl Into<String>>,
        allowed_actions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            tenant_patterns: tenant_patterns.into_iter().map(Into::into).collect(),
            allowed_actions: allowed_actions.into_iter().map(Into::into).collect(),
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[must_use]
pub struct RoleDefinition {
    #[serde(default)]
    pub cluster_permissions: Vec<String>,
    #[serde(default)]
    pub index_permissions: Vec<IndexPermission>,
    #[serde(default)]
    pub tenant_permissions: Vec<TenantPermission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl RoleDefinition {
    pub fn cluster_permission(mut self, permission: impl Into<String>) -> Self {
        self.cluster_permissions.push(permission.into());
        self
    }

    pub fn index_permission(mut self, permission: IndexPermission) -> Self {
        self.index_permissions.push(permission);
        self
    }

    pub fn tenant_permission(mut self, permission: TenantPermission) -> Self {
        self.tenant_permissions.push(permission);
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Role {
    #[serde(skip)]
    name: Option<String>,
    #[serde(flatten)]
    pub definition: RoleDefinition,
    #[serde(default)]
    pub reserved: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, rename = "static")]
    pub static_: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
#[must_use]
pub struct RoleMappingDefinition {
    #[serde(default)]
    pub backend_roles: Vec<String>,
    #[serde(default)]
    pub and_backend_roles: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl RoleMappingDefinition {
    pub fn backend_role(mut self, role: impl Into<String>) -> Self {
        self.backend_roles.push(role.into());
        self
    }

    pub fn and_backend_role(mut self, role: impl Into<String>) -> Self {
        self.and_backend_roles.push(role.into());
        self
    }

    pub fn host(mut self, host: impl Into<String>) -> Self {
        self.hosts.push(host.into());
        self
    }

    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.users.push(user.into());
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct RoleMapping {
    #[serde(skip)]
    name: Option<String>,
    #[serde(flatten)]
    pub definition: RoleMappingDefinition,
    #[serde(default)]
    pub reserved: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Writable settings bound to an indexer role's returned map key. Read-only
/// flags such as `reserved` are excluded. PUT has no atomic concurrency check.
#[derive(Clone)]
#[non_exhaustive]
pub struct RoleEdit {
    name: String,
    pub definition: RoleDefinition,
}

impl Role {
    /// Copies the writable definition and name from a fetched role, excluding server flags.
    pub fn edit(&self) -> Result<RoleEdit> {
        Ok(RoleEdit {
            name: self.name.clone().ok_or(Error::invalid(
                "role",
                "fetch the named role before editing it",
            ))?,
            definition: self.definition.clone(),
        })
    }
}

impl RoleEdit {
    pub fn role_name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for RoleEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleEdit")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
#[non_exhaustive]
pub struct RoleMappingEdit {
    name: String,
    pub definition: RoleMappingDefinition,
}

impl RoleMapping {
    /// Binds the writable mapping to its fetched name, excluding server flags.
    pub fn edit(&self) -> Result<RoleMappingEdit> {
        Ok(RoleMappingEdit {
            name: self.name.clone().ok_or(Error::invalid(
                "role_mapping",
                "fetch the named role mapping before editing it",
            ))?,
            definition: self.definition.clone(),
        })
    }
}

impl RoleMappingEdit {
    pub fn mapping_name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for RoleMappingEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleMappingEdit")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Account {
    pub user_name: String,
    #[serde(default)]
    pub backend_roles: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Mutation {
    pub status: String,
    pub message: String,
}

/// Native `/_plugins/_security/api` requests return direct results, not manager batches.
/// PUT replaces writable settings without checking for concurrent changes.
#[derive(Debug, Clone, Copy)]
pub struct IndexerSecurity<'a>(pub(super) &'a IndexerClient);

impl IndexerSecurity<'_> {
    /// Reads the authenticated indexer account via `GET /_plugins/_security/api/account`.
    pub async fn account(self) -> Result<Account> {
        self.read(
            Method::GET,
            &["_plugins", "_security", "api", "account"],
            None,
        )
        .await
    }

    /// Reads internal users keyed by name via `GET /_plugins/_security/api/internalusers`.
    pub async fn users(self) -> Result<BTreeMap<String, User>> {
        let mut users: BTreeMap<String, User> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "internalusers"],
                None,
            )
            .await?;
        for (name, user) in &mut users {
            user.name = Some(name.clone());
        }
        Ok(users)
    }

    /// Reads the internal user by name via `GET /_plugins/_security/api/internalusers/{name}`.
    pub async fn user(self, name: &str) -> Result<User> {
        name_valid(name)?;
        let mut users: BTreeMap<String, User> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "internalusers", name],
                None,
            )
            .await?;
        let mut user = users
            .remove(name)
            .ok_or(Error::protocol("requested indexer user is missing"))?;
        user.name = Some(name.into());
        Ok(user)
    }

    /// Creates or replaces the internal user via `PUT /_plugins/_security/api/internalusers/{name}`.
    pub async fn put_user(self, name: &str, user: &UserDefinition) -> Result<Mutation> {
        name_valid(name)?;
        strings("backend_roles", &user.backend_roles)?;
        strings("opendistro_security_roles", &user.opendistro_security_roles)?;
        let mut body = json!({"backend_roles":user.backend_roles, "opendistro_security_roles":user.opendistro_security_roles, "attributes":user.attributes});
        if let Some(password) = &user.password {
            body["password"] = json!(password.expose_secret());
        }
        if let Some(description) = &user.description {
            body["description"] = json!(description);
        }
        self.read(
            Method::PUT,
            &["_plugins", "_security", "api", "internalusers", name],
            Some(&body),
        )
        .await
    }

    /// Sends a full replacement through [`Self::put_user`] using the fetched name.
    pub async fn edit_user(self, edit: &UserEdit) -> Result<Mutation> {
        edit.invalid.check()?;
        self.put_user(&edit.name, &edit.definition).await
    }

    /// Deletes a single internal user via `DELETE /_plugins/_security/api/internalusers/{name}`.
    pub async fn delete_user(self, name: &str) -> Result<Mutation> {
        name_valid(name)?;
        self.read(
            Method::DELETE,
            &["_plugins", "_security", "api", "internalusers", name],
            None,
        )
        .await
    }

    /// Reads roles keyed by name via `GET /_plugins/_security/api/roles`.
    pub async fn roles(self) -> Result<BTreeMap<String, Role>> {
        let mut roles: BTreeMap<String, Role> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "roles"],
                None,
            )
            .await?;
        for (name, role) in &mut roles {
            role.name = Some(name.clone());
        }
        Ok(roles)
    }

    /// Reads the role by name via `GET /_plugins/_security/api/roles/{name}`.
    pub async fn role(self, name: &str) -> Result<Role> {
        name_valid(name)?;
        let mut roles: BTreeMap<String, Role> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "roles", name],
                None,
            )
            .await?;
        let mut role = roles
            .remove(name)
            .ok_or(Error::protocol("requested indexer role is missing"))?;
        role.name = Some(name.into());
        Ok(role)
    }

    /// Creates or replaces the role via `PUT /_plugins/_security/api/roles/{name}`.
    pub async fn put_role(self, name: &str, role: &RoleDefinition) -> Result<Mutation> {
        name_valid(name)?;
        strings("cluster_permissions", &role.cluster_permissions)?;
        for permission in &role.index_permissions {
            reserved_fields(
                &permission.extra,
                &[
                    "index_patterns",
                    "allowed_actions",
                    "dls",
                    "fls",
                    "masked_fields",
                ],
            )?;
            nonempty("index_patterns", &permission.index_patterns)?;
            nonempty("allowed_actions", &permission.allowed_actions)?;
            strings("fls", &permission.fls)?;
            strings("masked_fields", &permission.masked_fields)?;
            if !permission.dls.is_empty()
                && !serde_json::from_str::<Value>(&permission.dls).is_ok_and(|dls| dls.is_object())
            {
                return Err(Error::invalid("dls", "must be a JSON object"));
            }
        }
        for permission in &role.tenant_permissions {
            reserved_fields(&permission.extra, &["tenant_patterns", "allowed_actions"])?;
            nonempty("tenant_patterns", &permission.tenant_patterns)?;
            nonempty("allowed_actions", &permission.allowed_actions)?;
        }
        self.read(
            Method::PUT,
            &["_plugins", "_security", "api", "roles", name],
            Some(&to_json(role)?),
        )
        .await
    }

    /// Sends a full replacement through [`Self::put_role`] using the fetched name.
    pub async fn edit_role(self, edit: &RoleEdit) -> Result<Mutation> {
        self.put_role(&edit.name, &edit.definition).await
    }

    /// Deletes a single role via `DELETE /_plugins/_security/api/roles/{name}`.
    pub async fn delete_role(self, name: &str) -> Result<Mutation> {
        name_valid(name)?;
        self.read(
            Method::DELETE,
            &["_plugins", "_security", "api", "roles", name],
            None,
        )
        .await
    }

    /// Reads role mappings keyed by name via `GET /_plugins/_security/api/rolesmapping`.
    pub async fn role_mappings(self) -> Result<BTreeMap<String, RoleMapping>> {
        let mut mappings: BTreeMap<String, RoleMapping> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "rolesmapping"],
                None,
            )
            .await?;
        for (name, mapping) in &mut mappings {
            mapping.name = Some(name.clone());
        }
        Ok(mappings)
    }

    /// Reads the role mapping by name via `GET /_plugins/_security/api/rolesmapping/{name}`.
    pub async fn role_mapping(self, name: &str) -> Result<RoleMapping> {
        name_valid(name)?;
        let mut mappings: BTreeMap<String, RoleMapping> = self
            .read(
                Method::GET,
                &["_plugins", "_security", "api", "rolesmapping", name],
                None,
            )
            .await?;
        let mut mapping = mappings
            .remove(name)
            .ok_or(Error::protocol("requested indexer role mapping is missing"))?;
        mapping.name = Some(name.into());
        Ok(mapping)
    }

    /// Creates or replaces the role mapping via `PUT /_plugins/_security/api/rolesmapping/{name}`.
    pub async fn put_role_mapping(
        self,
        name: &str,
        mapping: &RoleMappingDefinition,
    ) -> Result<Mutation> {
        name_valid(name)?;
        strings("backend_roles", &mapping.backend_roles)?;
        strings("and_backend_roles", &mapping.and_backend_roles)?;
        strings("hosts", &mapping.hosts)?;
        strings("users", &mapping.users)?;
        self.read(
            Method::PUT,
            &["_plugins", "_security", "api", "rolesmapping", name],
            Some(&to_json(mapping)?),
        )
        .await
    }

    /// Deletes a single role mapping via `DELETE /_plugins/_security/api/rolesmapping/{name}`.
    pub async fn delete_role_mapping(self, name: &str) -> Result<Mutation> {
        name_valid(name)?;
        self.read(
            Method::DELETE,
            &["_plugins", "_security", "api", "rolesmapping", name],
            None,
        )
        .await
    }

    /// Sends a full replacement through [`Self::put_role_mapping`] using the fetched name.
    pub async fn edit_role_mapping(self, edit: &RoleMappingEdit) -> Result<Mutation> {
        self.put_role_mapping(&edit.name, &edit.definition).await
    }

    async fn read<T: DeserializeOwned>(
        self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<T> {
        self.0
            .raw(method, path, &[], body.map(crate::RequestBody::Json))
            .await?
            .json()
            .await
    }
}

fn reserved_fields(extra: &BTreeMap<String, Value>, fields: &[&str]) -> Result<()> {
    if extra.keys().any(|name| fields.contains(&name.as_str())) {
        return Err(Error::invalid(
            "extra",
            "repeats a modeled permission field",
        ));
    }
    Ok(())
}

fn name_valid(name: &str) -> Result<()> {
    segment("name", name)?;
    if name.contains('*') || name.chars().any(char::is_control) {
        return Err(Error::invalid(
            "name",
            "cannot contain wildcards or control characters",
        ));
    }
    Ok(())
}

fn strings(field: &'static str, values: &[String]) -> Result<()> {
    if values
        .iter()
        .any(|value| value.is_empty() || value.chars().any(char::is_control))
    {
        return Err(Error::invalid(
            field,
            "must be nonempty without control characters",
        ));
    }
    Ok(())
}

fn nonempty(field: &'static str, values: &[String]) -> Result<()> {
    if values.is_empty() {
        return Err(Error::invalid(field, "cannot be empty"));
    }
    strings(field, values)
}
