use super::ManagerClient;
use crate::{
    Error, HttpResponse, RequestBody, Result, SecretString,
    manager::protocol::api_code,
    transport::{JsonResponse, basic, bearer, http::Operation},
};
use base64::Engine;
use reqwest::{Method, header::HeaderValue};
use serde_json::Value;
use std::{fmt, sync::atomic::Ordering};

#[derive(Clone)]
#[non_exhaustive]
pub enum ManagerAuth {
    /// Obtains and refreshes a JWT through `POST /security/user/authenticate`.
    Credentials {
        username: String,
        password: SecretString,
    },
    /// Logs in through `POST /security/user/authenticate/run_as`. See [`Self::run_as`].
    RunAs {
        username: String,
        password: SecretString,
        context: Value,
    },
    /// Uses a caller-supplied token without refreshing it.
    Bearer(SecretString),
}

/// Omits the authorization context, which can describe a person.
impl fmt::Debug for ManagerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credentials { username, password } => f
                .debug_struct("Credentials")
                .field("username", username)
                .field("password", password)
                .finish(),
            Self::RunAs {
                username, password, ..
            } => f
                .debug_struct("RunAs")
                .field("username", username)
                .field("password", password)
                .finish_non_exhaustive(),
            Self::Bearer(token) => f.debug_tuple("Bearer").field(token).finish(),
        }
    }
}

impl ManagerAuth {
    pub fn credentials(username: impl Into<String>, password: impl Into<SecretString>) -> Self {
        Self::Credentials {
            username: username.into(),
            password: password.into(),
        }
    }

    /// Acts for someone else: a service account logs in and the manager assigns
    /// roles by matching `context` against its role mapping rules. The account
    /// needs `allow_run_as`, see [`Security::set_run_as`].
    ///
    /// `context` is a JSON object of your choosing, such as
    /// `{"name": "analyst", "groups": ["soc-l1"]}`, with at least one value that
    /// is not null.
    ///
    /// A context that matches no rule still logs in, but without roles. In the
    /// default RBAC mode `white` it is denied every call that needs a permission.
    /// **In mode `black` it is allowed all of them**, because `black` permits
    /// whatever no policy denies. In both modes it can call
    /// [`Security::log_out`], which needs no permission and logs out everyone the
    /// service account represents.
    ///
    /// [`Security::log_out`]: crate::manager::security::Security::log_out
    /// [`Security::set_run_as`]: crate::manager::security::Security::set_run_as
    pub fn run_as(
        username: impl Into<String>,
        password: impl Into<SecretString>,
        context: Value,
    ) -> Self {
        Self::RunAs {
            username: username.into(),
            password: password.into(),
            context,
        }
    }

    pub fn bearer(token: impl Into<SecretString>) -> Self {
        Self::Bearer(token.into())
    }

    pub(super) fn validate(&self) -> Result<()> {
        match self {
            ManagerAuth::Credentials { username, password } => {
                basic(username, password.expose_secret())?;
            }
            ManagerAuth::RunAs {
                username,
                password,
                context,
            } => {
                basic(username, password.expose_secret())?;
                // The manager drops null values. It treats an empty rest as no
                // context and grants the account's own roles instead of the ones
                // for the represented person.
                if context
                    .as_object()
                    .is_none_or(|context| context.values().all(Value::is_null))
                {
                    return Err(Error::invalid(
                        "context",
                        "must be a JSON object with a value that is not null",
                    ));
                }
            }
            ManagerAuth::Bearer(secret) => {
                bearer(secret.expose_secret())?;
            }
        }
        Ok(())
    }
}

pub(super) struct Token {
    header: HeaderValue,
    generation: u64,
    expires_at: Option<i64>,
}

impl ManagerClient {
    pub(super) async fn token(
        &self,
        rejected: Option<u64>,
        operation: Operation,
    ) -> Result<(HeaderValue, u64)> {
        if let ManagerAuth::Bearer(secret) = &self.0.auth {
            return Ok((bearer(secret.expose_secret())?, 0));
        }

        let mut cached = self.0.token.lock().await;
        if self.0.logged_out.swap(false, Ordering::AcqRel)
            && let Some(token) = cached.as_mut()
        {
            token.expires_at = Some(0);
        }
        if let Some(token) = cached.as_ref() {
            let fresh = token
                .expires_at
                .is_none_or(|exp| exp > jiff::Timestamp::now().as_second() + 30);
            if fresh && rejected != Some(token.generation) {
                return Ok((token.header.clone(), token.generation));
            }
        }
        let response = match &self.0.auth {
            ManagerAuth::Bearer(_) => unreachable!("returned above"),
            ManagerAuth::Credentials { username, password } => {
                let auth = basic(username, password.expose_secret())?;
                self.login(&auth, operation).await?
            }
            ManagerAuth::RunAs {
                username,
                password,
                context,
            } => {
                let auth = basic(username, password.expose_secret())?;
                self.login_as(&auth, context, operation).await?
            }
        };
        let body = JsonResponse::read(response).await?;
        api_code(&body.value, &body.metadata)?;
        let secret = body
            .value
            .pointer("/data/token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                Error::response_protocol(
                    "authentication response has no token",
                    body.metadata.clone(),
                )
            })?;
        let header = bearer(secret)?;
        let expires_at = secret
            .split('.')
            .nth(1)
            .and_then(|part| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(part)
                    .ok()
            })
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|claims| claims.get("exp").and_then(Value::as_i64));
        let generation = cached.as_ref().map_or(1, |token| token.generation + 1);
        *cached = Some(Token {
            header: header.clone(),
            generation,
            expires_at,
        });
        Ok((header, generation))
    }

    /// Makes the next request log in again instead of using the cached token.
    pub(in crate::manager) fn forget_token(&self) {
        self.0.logged_out.store(true, Ordering::Release);
    }

    async fn login(&self, auth: &HeaderValue, operation: Operation) -> Result<HttpResponse> {
        self.0
            .transport
            .send(
                Method::POST,
                &["security", "user", "authenticate"],
                &[],
                None,
                auth,
                false,
                &self.1,
                operation,
            )
            .await
    }

    async fn login_as(
        &self,
        auth: &HeaderValue,
        context: &Value,
        operation: Operation,
    ) -> Result<HttpResponse> {
        self.0
            .transport
            .send(
                Method::POST,
                &["security", "user", "authenticate", "run_as"],
                &[],
                Some(RequestBody::Json(context)),
                auth,
                false,
                &self.1,
                operation,
            )
            .await
    }
}
