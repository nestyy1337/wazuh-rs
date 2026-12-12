use super::ManagerClient;
use crate::{
    Error, Result, SecretString,
    manager::protocol::api_code,
    transport::{JsonResponse, basic, bearer, http::Operation},
};
use base64::Engine;
use reqwest::{Method, header::HeaderValue};
use serde_json::Value;

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ManagerAuth {
    /// Obtains and refreshes a JWT through `POST /security/user/authenticate`.
    Credentials {
        username: String,
        password: SecretString,
    },
    /// Uses a caller-supplied token without refreshing it.
    Bearer(SecretString),
}

impl ManagerAuth {
    pub fn credentials(username: impl Into<String>, password: impl Into<SecretString>) -> Self {
        Self::Credentials {
            username: username.into(),
            password: password.into(),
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
        if let Some(token) = cached.as_ref() {
            let fresh = token
                .expires_at
                .is_none_or(|exp| exp > jiff::Timestamp::now().as_second() + 30);
            if fresh && rejected != Some(token.generation) {
                return Ok((token.header.clone(), token.generation));
            }
        }
        let ManagerAuth::Credentials { username, password } = &self.0.auth else {
            unreachable!()
        };
        let auth = basic(username, password.expose_secret())?;
        let response = self
            .0
            .transport
            .send(
                Method::POST,
                &["security", "user", "authenticate"],
                &[],
                None,
                &auth,
                false,
                &self.1,
                operation,
            )
            .await?;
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
}
