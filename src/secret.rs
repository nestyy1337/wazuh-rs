use serde::Deserialize;
use std::fmt;
use zeroize::Zeroizing;

/// An owned secret. Debug is redacted; serialization is deliberately absent.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(String::deserialize(deserializer)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_accepts_held_secrets_and_plain_strings() {
        let secret = SecretString::new("from-a-vault");
        let manager = crate::ManagerAuth::credentials("wazuh-wui", secret.clone());
        let indexer = crate::IndexerAuth::basic("admin", secret);
        assert!(
            matches!(manager, crate::ManagerAuth::Credentials { password, .. } if password.expose_secret() == "from-a-vault")
        );
        assert!(
            matches!(indexer, crate::IndexerAuth::Basic { password, .. } if password.expose_secret() == "from-a-vault")
        );
        let _ = crate::ManagerAuth::bearer(String::from("token"));
    }
}
