//! Manager RBAC administration. Indexer permissions are a separate contract.

use crate::{
    Acknowledgement, Batch, Error, ManagerClient, Method, Query, Result, SecretString,
    error::Deferred, manager::pagination::Pages,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fmt};

/// A positive manager RBAC object ID, not an agent ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct SecurityId(u64);

impl SecurityId {
    pub fn new(value: u64) -> Result<Self> {
        if value == 0 {
            return Err(Error::invalid("id", "must be positive"));
        }
        Ok(Self(value))
    }
    pub fn get(self) -> u64 {
        self.0
    }
}
impl TryFrom<u64> for SecurityId {
    type Error = Error;
    fn try_from(value: u64) -> Result<Self> {
        Self::new(value)
    }
}
impl From<SecurityId> for u64 {
    fn from(value: SecurityId) -> Self {
        value.0
    }
}

#[derive(Clone, Deserialize)]
#[non_exhaustive]
pub struct User {
    pub id: SecurityId,
    pub username: String,
    #[serde(default)]
    pub roles: Vec<SecurityId>,
    #[serde(default)]
    pub allow_run_as: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("roles", &self.roles)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Role {
    pub id: SecurityId,
    pub name: String,
    #[serde(default)]
    pub policies: Vec<SecurityId>,
    #[serde(default)]
    pub users: Vec<SecurityId>,
    #[serde(default)]
    pub rules: Vec<SecurityId>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct Policy {
    pub id: SecurityId,
    pub name: String,
    /// Reads preserve policies outside the typed writable subset.
    pub policy: Value,
    #[serde(default)]
    pub roles: Vec<SecurityId>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A manager role mapping rule (`/security/rules`), unrelated to detection rules.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct MappingRule {
    pub id: SecurityId,
    pub name: String,
    pub rule: Value,
    #[serde(default)]
    pub roles: Vec<SecurityId>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A replacement bound to a retrieved policy. No atomic concurrency check.
#[derive(Clone)]
#[must_use]
pub struct PolicyEdit {
    id: SecurityId,
    name: String,
    policy: Value,
    invalid: Deferred,
}

impl Policy {
    pub fn edit(&self) -> PolicyEdit {
        PolicyEdit {
            id: self.id,
            name: self.name.clone(),
            policy: self.policy.clone(),
            invalid: Deferred::default(),
        }
    }
}

impl PolicyEdit {
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Replaces the entire policy object, dropping any unmodeled fields.
    /// Use individual setters to preserve them.
    pub fn definition(mut self, definition: &PolicyDefinition) -> Self {
        self.policy = json!(definition);
        self
    }

    pub fn actions(self, actions: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.set(
            "actions",
            json!(actions.into_iter().map(Into::into).collect::<Vec<String>>()),
        )
    }

    pub fn resources(self, resources: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.set(
            "resources",
            json!(
                resources
                    .into_iter()
                    .map(Into::into)
                    .collect::<Vec<String>>()
            ),
        )
    }

    pub fn effect(self, effect: Effect) -> Self {
        self.set("effect", json!(effect))
    }

    /// Sets one policy field. A retrieved policy that is not a JSON object
    /// fails `edit_policy`.
    fn set(mut self, field: &str, value: Value) -> Self {
        if let Some(policy) = self.policy.as_object_mut() {
            policy.insert(field.into(), value);
        } else {
            self.invalid
                .record::<()>(Err(Error::invalid("policy", "must be a JSON object")));
        }
        self
    }
}

impl fmt::Debug for PolicyEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyEdit")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// A replacement bound to a retrieved mapping rule. Associations are retained server-side.
#[derive(Clone)]
#[must_use]
pub struct MappingRuleEdit {
    id: SecurityId,
    name: String,
    rule: Value,
}

impl MappingRule {
    pub fn edit(&self) -> MappingRuleEdit {
        MappingRuleEdit {
            id: self.id,
            name: self.name.clone(),
            rule: self.rule.clone(),
        }
    }
}

impl MappingRuleEdit {
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn rule(mut self, rule: Value) -> Self {
        self.rule = rule;
        self
    }
}

impl fmt::Debug for MappingRuleEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MappingRuleEdit")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

/// Writable policy fields only. No retrieved identity or association is resubmitted.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyDefinition {
    actions: Vec<String>,
    resources: Vec<String>,
    effect: Effect,
}

#[derive(Deserialize)]
struct PolicyFields {
    actions: Vec<String>,
    resources: Vec<String>,
    effect: Effect,
}

impl PolicyDefinition {
    /// Requires at least one action and one resource. The manager evaluates the policy.
    pub fn new(
        effect: Effect,
        actions: impl IntoIterator<Item = impl Into<String>>,
        resources: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self> {
        let definition = Self {
            actions: actions.into_iter().map(Into::into).collect(),
            resources: resources.into_iter().map(Into::into).collect(),
            effect,
        };
        if definition.actions.is_empty()
            || definition.resources.is_empty()
            || definition
                .actions
                .iter()
                .chain(&definition.resources)
                .any(|value| value.is_empty() || value.chars().any(char::is_control))
        {
            return Err(Error::invalid(
                "policy",
                "needs nonempty actions and resources",
            ));
        }
        Ok(definition)
    }
}

/// What a user may do when no policy covers an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RbacMode {
    /// Denies whatever no policy allows. The manager's default.
    White,
    /// Allows whatever no policy denies.
    Black,
}

/// Login settings for the whole manager API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecurityConfiguration {
    /// Token lifetime in seconds. The manager accepts 30 or more and defaults to 900.
    /// This client renews a token 30 seconds before it expires, so a lifetime near
    /// the minimum makes it log in before every request.
    pub auth_token_exp_timeout: u64,
    pub rbac_mode: RbacMode,
}

impl SecurityConfiguration {
    /// Takes every setting, because an update replaces them all.
    pub fn new(auth_token_exp_timeout: u64, rbac_mode: RbacMode) -> Self {
        Self {
            auth_token_exp_timeout,
            rbac_mode,
        }
    }
}

/// Manager `/security` operations. ID slices must be nonempty.
///
/// Batch methods retain item failures. Assigning or removing associations is
/// a separate request from creating, replacing or deleting the objects.
#[derive(Debug, Clone, Copy)]
pub struct Security<'a>(pub(super) &'a ManagerClient);

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct CurrentUser {
    pub id: SecurityId,
    pub username: String,
    #[serde(default)]
    pub allow_run_as: bool,
    #[serde(default)]
    pub roles: Vec<EffectiveRole>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct EffectiveRole {
    pub id: SecurityId,
    pub name: String,
    #[serde(default)]
    pub policies: Vec<Policy>,
    /// The mapping rules that can grant this role to a `run_as` login.
    #[serde(default)]
    pub rules: Vec<MappingRule>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct EffectivePolicies {
    /// The manager reports `white` or `black`.
    pub rbac_mode: String,
    /// Maps action names to resource names and their allow or deny effects.
    #[serde(flatten)]
    pub actions: BTreeMap<String, BTreeMap<String, Effect>>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct ActionDescription {
    pub description: String,
    pub resources: Vec<String>,
    pub related_endpoints: Vec<String>,
    pub example: Value,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct ResourceDescription {
    pub description: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

macro_rules! list {
    ($method:ident, $model:ty, $route:literal, $pages:ident) => {
        #[doc = concat!("Reads one page from `GET /security/", $route, "` (`security:read`).")]
        pub async fn $method(self, query: &Query) -> Result<Batch<$model>> {
            self.0
                .batch(Method::GET, &["security", $route], &query.params()?, None)
                .await
        }
        #[doc = concat!("Streams [`Self::", stringify!($method), "`] from the query offset, stopping after a failed batch.")]
        pub fn $pages(self, query: Query) -> Pages<$model> {
            self.0.pages(vec!["security".into(), $route.into()], query)
        }
    };
}

impl Security<'_> {
    /// Returns the authenticated user and expanded roles in a batch.
    ///
    /// `GET /security/users/me`.
    pub async fn current_user(self) -> Result<Batch<CurrentUser>> {
        self.0
            .batch(Method::GET, &["security", "users", "me"], &[], None)
            .await
    }

    /// Revokes the tokens of the current user, including this client's. For a
    /// [`ManagerAuth::run_as`](crate::ManagerAuth::run_as) client that user is the
    /// service account, so this logs out everyone it represents.
    ///
    /// **Do not rely on this for a leaked token.** Use
    /// [`Self::revoke_all_tokens`]. The manager reports success, but a token can
    /// stay valid until it expires:
    ///
    /// - The manager checks tokens in two processes by default, each with its own
    ///   cache. Up to 4.14.12, one of them can miss the revocation.
    /// - Before 4.14.8, nothing is revoked for a user without roles of its own,
    ///   which is typical for a run-as service account.
    ///
    /// A client with credentials logs in again on its next request. The manager
    /// compares whole seconds, so a token issued in the same second is rejected
    /// too and that request can still fail with HTTP 401.
    ///
    /// `DELETE /security/user/authenticate`.
    pub async fn log_out(self) -> Result<Acknowledgement> {
        let receipt = self
            .0
            .acknowledged(
                Method::DELETE,
                &["security", "user", "authenticate"],
                &[],
                None,
            )
            .await?;

        // The old token can still work, see above, so a 401 may never come.
        self.0.forget_token();
        Ok(receipt)
    }

    /// Revokes the tokens of all users, including this client's. Use it when an API
    /// credential leaked, after changing the password: revoking does not stop
    /// anyone from logging in again.
    ///
    /// **On a cluster, success does not prove that every node revoked its tokens.**
    /// Wazuh skips nodes that are disconnected or that the user may not see, so the
    /// user needs `cluster:read` for every node. From the others it returns the
    /// result of only one. If another fails, for example because a daemon is
    /// stopped there, the call still succeeds and tokens of that node stay valid.
    ///
    /// The manager replaces its signing keys, so this covers every token. A client
    /// with credentials logs in again after the first HTTP 401. A request sent
    /// before all manager processes have the new keys can still fail with 401.
    ///
    /// `PUT /security/user/revoke`. RBAC: `security:revoke`, and `cluster:read` when
    /// clustering is enabled.
    pub async fn revoke_all_tokens(self) -> Result<Acknowledgement> {
        self.0
            .acknowledged(Method::PUT, &["security", "user", "revoke"], &[], None)
            .await
    }

    /// Allows or forbids [`ManagerAuth::run_as`](crate::ManagerAuth::run_as)
    /// logins for a user and revokes the user's tokens, with the same exceptions as
    /// [`Self::log_out`].
    ///
    /// `PUT /security/users/{user_id}/run_as`. RBAC: `security:edit_run_as`.
    pub async fn set_run_as(self, user: SecurityId, allow: bool) -> Result<Batch<User>> {
        self.0
            .batch(
                Method::PUT,
                &["security", "users", &user.get().to_string(), "run_as"],
                &[("allow_run_as".into(), allow.to_string())],
                None,
            )
            .await
    }

    /// Reads the token lifetime and RBAC mode.
    ///
    /// `GET /security/config`. RBAC: `security:read_config`.
    pub async fn configuration(self) -> Result<SecurityConfiguration> {
        self.0
            .data(Method::GET, &["security", "config"], &[], None)
            .await
    }

    /// Replaces the token lifetime and RBAC mode, and revokes the tokens of all
    /// users. On a cluster it skips disconnected nodes, and a node that fails can go
    /// unreported, as with [`Self::revoke_all_tokens`]. Unlike there, it does not
    /// matter which nodes the user may see. Later requests behave as described
    /// there. An error can arrive after the settings changed.
    ///
    /// This always sends both fields. The manager stores only what it receives: an
    /// omitted field makes it reject valid tokens and returns to its default at
    /// the next restart.
    ///
    /// `PUT /security/config`. RBAC: `security:update_config`.
    pub async fn replace_configuration(
        self,
        configuration: &SecurityConfiguration,
    ) -> Result<Acknowledgement> {
        if configuration.auth_token_exp_timeout < 30 {
            return Err(Error::invalid(
                "auth_token_exp_timeout",
                "must be at least 30 seconds",
            ));
        }
        self.0
            .acknowledged(
                Method::PUT,
                &["security", "config"],
                &[],
                Some(&json!(configuration)),
            )
            .await
    }

    /// Restores the settings that the manager started with, and revokes tokens like
    /// [`Self::replace_configuration`].
    ///
    /// **These are Wazuh's defaults only if the manager started with them.** At
    /// startup Wazuh overwrites its defaults with the stored settings, so after a
    /// restart a reset can keep mode `black` and still report success. To be sure
    /// of the defaults, pass `SecurityConfiguration::new(900, RbacMode::White)` to
    /// [`Self::replace_configuration`].
    ///
    /// `DELETE /security/config`. RBAC: `security:update_config`.
    pub async fn reset_configuration(self) -> Result<Acknowledgement> {
        self.0
            .acknowledged(Method::DELETE, &["security", "config"], &[], None)
            .await
    }

    /// Returns the current user's processed permissions as a single action map.
    ///
    /// `GET /security/users/me/policies`.
    pub async fn effective_policies(self) -> Result<EffectivePolicies> {
        self.0
            .data(
                Method::GET,
                &["security", "users", "me", "policies"],
                &[],
                None,
            )
            .await
    }

    /// Lists RBAC action definitions, optionally filtered by endpoint, not the caller's grants.
    ///
    /// `GET /security/actions`. RBAC: `security:read_config`.
    pub async fn actions(
        self,
        endpoint: Option<&str>,
    ) -> Result<BTreeMap<String, ActionDescription>> {
        let query = endpoint
            .map(|value| ("endpoint".into(), value.into()))
            .into_iter()
            .collect::<Vec<_>>();
        self.0
            .data(Method::GET, &["security", "actions"], &query, None)
            .await
    }

    /// Lists resource definitions, optionally filtered by resource name.
    ///
    /// `GET /security/resources`. RBAC: `security:read_config`.
    pub async fn resources(
        self,
        resource: Option<&str>,
    ) -> Result<BTreeMap<String, ResourceDescription>> {
        let query = resource
            .map(|value| ("resource".into(), value.into()))
            .into_iter()
            .collect::<Vec<_>>();
        self.0
            .data(Method::GET, &["security", "resources"], &query, None)
            .await
    }
    list!(users, User, "users", users_pages);
    list!(roles, Role, "roles", roles_pages);
    list!(policies, Policy, "policies", policies_pages);
    list!(mapping_rules, MappingRule, "rules", mapping_rules_pages);

    /// Creates a manager user without assigning roles.
    ///
    /// `POST /security/users`. RBAC: `security:create_user`.
    pub async fn create_user(self, username: &str, password: &SecretString) -> Result<Batch<User>> {
        name(username)?;
        password_nonempty(password)?;
        self.0
            .batch(
                Method::POST,
                &["security", "users"],
                &[],
                Some(&json!({"username":username,"password":password.expose_secret()})),
            )
            .await
    }

    /// Updates the password by numeric user ID, not username.
    ///
    /// `PUT /security/users/{user_id}`. RBAC: `security:update`.
    pub async fn change_password(
        self,
        user: SecurityId,
        password: &SecretString,
    ) -> Result<Batch<User>> {
        password_nonempty(password)?;
        self.0
            .batch(
                Method::PUT,
                &["security", "users", &user.get().to_string()],
                &[],
                Some(&json!({"password":password.expose_secret()})),
            )
            .await
    }

    /// Deletes users by ID and retains per-item failures.
    ///
    /// `DELETE /security/users`. RBAC: `security:delete`.
    pub async fn delete_users(self, users: &[SecurityId]) -> Result<Batch<User>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "users"],
                &ids("user_ids", users)?,
                None,
            )
            .await
    }

    /// Creates a named role without assigning policies or users.
    ///
    /// `POST /security/roles`. RBAC: `security:create`.
    pub async fn create_role(self, role_name: &str) -> Result<Batch<Role>> {
        name(role_name)?;
        self.0
            .batch(
                Method::POST,
                &["security", "roles"],
                &[],
                Some(&json!({"name":role_name})),
            )
            .await
    }

    /// Changes only the role name, addressing the role by ID.
    ///
    /// `PUT /security/roles/{role_id}`. RBAC: `security:update`.
    pub async fn rename_role(self, role: SecurityId, role_name: &str) -> Result<Batch<Role>> {
        name(role_name)?;
        self.0
            .batch(
                Method::PUT,
                &["security", "roles", &role.get().to_string()],
                &[],
                Some(&json!({"name":role_name})),
            )
            .await
    }

    /// Deletes roles by ID and retains per-item failures.
    ///
    /// `DELETE /security/roles`. RBAC: `security:delete`.
    pub async fn delete_roles(self, roles: &[SecurityId]) -> Result<Batch<Role>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "roles"],
                &ids("role_ids", roles)?,
                None,
            )
            .await
    }

    /// Creates the policy without attaching it to a role.
    ///
    /// `POST /security/policies`. RBAC: `security:create`.
    pub async fn create_policy(
        self,
        policy_name: &str,
        definition: &PolicyDefinition,
    ) -> Result<Batch<Policy>> {
        name(policy_name)?;
        self.0
            .batch(
                Method::POST,
                &["security", "policies"],
                &[],
                Some(&json!({"name":policy_name,"policy":definition})),
            )
            .await
    }

    /// Full replacement of the submitted name and policy, with no atomic
    /// concurrency token. Association edits use separate methods.
    pub async fn replace_policy(
        self,
        policy: SecurityId,
        policy_name: &str,
        definition: &PolicyDefinition,
    ) -> Result<Batch<Policy>> {
        name(policy_name)?;
        self.0
            .batch(
                Method::PUT,
                &["security", "policies", &policy.get().to_string()],
                &[],
                Some(&json!({"name":policy_name,"policy":definition})),
            )
            .await
    }

    /// Retains the retrieved policy object, including its unmodeled fields.
    /// Replaces the name and policy without changing associations or checking a revision.
    pub async fn edit_policy(self, edit: &PolicyEdit) -> Result<Batch<Policy>> {
        edit.invalid.check()?;
        name(&edit.name)?;
        let definition: PolicyFields = serde_json::from_value(edit.policy.clone())
            .map_err(|_| Error::invalid("policy", "needs actions, resources and effect"))?;
        PolicyDefinition::new(definition.effect, definition.actions, definition.resources)?;
        self.0
            .batch(
                Method::PUT,
                &["security", "policies", &edit.id.get().to_string()],
                &[],
                Some(&json!({"name":edit.name,"policy":edit.policy})),
            )
            .await
    }

    /// Deletes policies by ID and retains per-item failures.
    ///
    /// `DELETE /security/policies`. RBAC: `security:delete`.
    pub async fn delete_policies(self, policies: &[SecurityId]) -> Result<Batch<Policy>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "policies"],
                &ids("policy_ids", policies)?,
                None,
            )
            .await
    }

    /// Creates a role mapping from a nonempty JSON object.
    ///
    /// `POST /security/rules`. RBAC: `security:create`.
    pub async fn create_mapping_rule(
        self,
        rule_name: &str,
        rule: &Value,
    ) -> Result<Batch<MappingRule>> {
        name(rule_name)?;
        mapping(rule)?;
        self.0
            .batch(
                Method::POST,
                &["security", "rules"],
                &[],
                Some(&json!({"name":rule_name,"rule":rule})),
            )
            .await
    }

    /// Replaces the name and entire rule object, not its role associations.
    ///
    /// `PUT /security/rules/{rule_id}`. RBAC: `security:update`.
    pub async fn replace_mapping_rule(
        self,
        id: SecurityId,
        rule_name: &str,
        rule: &Value,
    ) -> Result<Batch<MappingRule>> {
        name(rule_name)?;
        mapping(rule)?;
        self.0
            .batch(
                Method::PUT,
                &["security", "rules", &id.get().to_string()],
                &[],
                Some(&json!({"name":rule_name,"rule":rule})),
            )
            .await
    }

    /// Submits the bound name and rule through [`Self::replace_mapping_rule`].
    pub async fn edit_mapping_rule(self, edit: &MappingRuleEdit) -> Result<Batch<MappingRule>> {
        self.replace_mapping_rule(edit.id, &edit.name, &edit.rule)
            .await
    }

    /// Deletes mapping rules by ID and retains per-item failures.
    ///
    /// `DELETE /security/rules`. RBAC: `security:delete`.
    pub async fn delete_mapping_rules(self, rules: &[SecurityId]) -> Result<Batch<MappingRule>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "rules"],
                &ids("rule_ids", rules)?,
                None,
            )
            .await
    }

    /// Attaches the selected roles to one user.
    ///
    /// `POST /security/users/{user_id}/roles`. RBAC: `security:update`.
    pub async fn assign_roles(self, user: SecurityId, roles: &[SecurityId]) -> Result<Batch<User>> {
        self.0
            .batch(
                Method::POST,
                &["security", "users", &user.get().to_string(), "roles"],
                &ids("role_ids", roles)?,
                None,
            )
            .await
    }

    /// Detaches roles from one user without deleting them.
    ///
    /// `DELETE /security/users/{user_id}/roles`. RBAC: `security:delete`.
    pub async fn remove_roles(self, user: SecurityId, roles: &[SecurityId]) -> Result<Batch<User>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "users", &user.get().to_string(), "roles"],
                &ids("role_ids", roles)?,
                None,
            )
            .await
    }

    /// Attaches the selected policies to one role.
    ///
    /// `POST /security/roles/{role_id}/policies`. RBAC: `security:update`.
    pub async fn assign_policies(
        self,
        role: SecurityId,
        policies: &[SecurityId],
    ) -> Result<Batch<Role>> {
        self.0
            .batch(
                Method::POST,
                &["security", "roles", &role.get().to_string(), "policies"],
                &ids("policy_ids", policies)?,
                None,
            )
            .await
    }

    /// Detaches policies from one role without deleting them.
    ///
    /// `DELETE /security/roles/{role_id}/policies`. RBAC: `security:delete`.
    pub async fn remove_policies(
        self,
        role: SecurityId,
        policies: &[SecurityId],
    ) -> Result<Batch<Role>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "roles", &role.get().to_string(), "policies"],
                &ids("policy_ids", policies)?,
                None,
            )
            .await
    }

    /// Attaches the selected mapping rules to one role.
    ///
    /// `POST /security/roles/{role_id}/rules`. RBAC: `security:update`.
    pub async fn assign_mapping_rules(
        self,
        role: SecurityId,
        rules: &[SecurityId],
    ) -> Result<Batch<Role>> {
        self.0
            .batch(
                Method::POST,
                &["security", "roles", &role.get().to_string(), "rules"],
                &ids("rule_ids", rules)?,
                None,
            )
            .await
    }

    /// Detaches mapping rules from one role without deleting them.
    ///
    /// `DELETE /security/roles/{role_id}/rules`. RBAC: `security:delete`.
    pub async fn remove_mapping_rules(
        self,
        role: SecurityId,
        rules: &[SecurityId],
    ) -> Result<Batch<Role>> {
        self.0
            .batch(
                Method::DELETE,
                &["security", "roles", &role.get().to_string(), "rules"],
                &ids("rule_ids", rules)?,
                None,
            )
            .await
    }
}

fn name(value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 64 || value.chars().any(char::is_control) {
        return Err(Error::invalid(
            "name",
            "must be nonempty without control characters",
        ));
    }
    Ok(())
}

fn password_nonempty(value: &SecretString) -> Result<()> {
    if value.expose_secret().is_empty() {
        return Err(Error::invalid("password", "cannot be empty"));
    }
    Ok(())
}

fn mapping(value: &Value) -> Result<()> {
    if value.as_object().is_none_or(serde_json::Map::is_empty) {
        return Err(Error::invalid("rule", "must be a nonempty JSON object"));
    }
    Ok(())
}

fn ids(parameter: &str, ids: &[SecurityId]) -> Result<Vec<(String, String)>> {
    if ids.is_empty() {
        return Err(Error::invalid("ids", "cannot be empty"));
    }
    Ok(vec![(
        parameter.into(),
        ids.iter()
            .map(|id| id.get().to_string())
            .collect::<Vec<_>>()
            .join(","),
    )])
}
