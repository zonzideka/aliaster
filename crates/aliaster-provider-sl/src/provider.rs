//! `AliasProvider` adapter. Every method delegates to [`crate::SlctlSession`].

use crate::config::SessionSettings;
use crate::session::{CreatedAlias, SlctlSession};
use aliaster_core::{
    AliasCapability, AliasProvider, AliasSpec, AliasterError, ErrorCode, HiddenTransportAddress,
    InternalAliasRef, InternalRoute, SecretSource,
};
use async_trait::async_trait;
use std::collections::BTreeSet;

/// SimpleLogin driver. Constructing it requires a session, never a bare client.
pub struct SimpleLoginProvider {
    session: SlctlSession,
}

impl SimpleLoginProvider {
    pub fn connect(
        secrets: &dyn SecretSource,
        settings: SessionSettings,
    ) -> Result<Self, AliasterError> {
        Ok(Self {
            session: SlctlSession::connect(secrets, settings)?,
        })
    }

    pub fn session(&self) -> &SlctlSession {
        &self.session
    }

    fn require(&self, needed: &[AliasCapability]) -> Result<(), AliasterError> {
        let have = AliasProvider::capabilities(self);
        if needed.iter().all(|cap| have.contains(cap)) {
            Ok(())
        } else {
            Err(AliasterError::new(
                ErrorCode::UnsupportedAliasCapability,
                "alias provider does not support this operation",
            ))
        }
    }
}

#[async_trait]
impl AliasProvider for SimpleLoginProvider {
    fn driver(&self) -> &'static str {
        "simplelogin"
    }

    fn capabilities(&self) -> BTreeSet<AliasCapability> {
        BTreeSet::from([
            AliasCapability::CreateAlias,
            AliasCapability::DisableAlias,
            AliasCapability::CustomDomain,
            AliasCapability::ForwardInbound,
            AliasCapability::ReplyAsAlias,
            AliasCapability::InitiateAsAlias,
            AliasCapability::ContactIsolation,
            AliasCapability::CorrespondentAddress,
        ])
    }

    async fn create_alias(&self, spec: &AliasSpec) -> Result<InternalAliasRef, AliasterError> {
        self.require(&[AliasCapability::CreateAlias])?;
        let local = spec.local_part.as_deref().unwrap_or("").trim();
        let domain = spec.domain.trim();
        if local.is_empty() || domain.is_empty() {
            return Err(AliasterError::new(
                ErrorCode::AliasProviderError,
                "alias local_part and domain are required",
            ));
        }
        let email = format!("{local}@{domain}");
        let created: CreatedAlias = self
            .session
            .create_alias(&email, spec.note.as_deref(), spec.mailbox_email.as_deref())
            .await?;
        Ok(InternalAliasRef {
            public_address: created.email,
            provider_alias_id: created.provider_alias_id,
            provider_selector: Some(self.driver().to_string()),
        })
    }

    async fn disable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        self.require(&[AliasCapability::DisableAlias])?;
        require_address(&alias_ref.public_address)?;
        self.session
            .set_alias_enabled(&alias_ref.public_address, false)
            .await?;
        Ok(())
    }

    async fn enable_alias(&self, alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        self.require(&[AliasCapability::DisableAlias])?;
        require_address(&alias_ref.public_address)?;
        self.session
            .set_alias_enabled(&alias_ref.public_address, true)
            .await?;
        Ok(())
    }

    async fn delete_alias(&self, _alias_ref: &InternalAliasRef) -> Result<(), AliasterError> {
        self.require(&[AliasCapability::DeleteAlias])?;
        Ok(())
    }

    async fn bind_correspondent(
        &self,
        alias_ref: &InternalAliasRef,
        correspondent_email: &str,
    ) -> Result<InternalRoute, AliasterError> {
        self.require(&[
            AliasCapability::CorrespondentAddress,
            AliasCapability::InitiateAsAlias,
            AliasCapability::ContactIsolation,
        ])?;
        let correspondent = correspondent_email.trim();
        if !correspondent.contains('@') {
            return Err(AliasterError::new(
                ErrorCode::AliasProviderError,
                "correspondent address is invalid",
            ));
        }
        require_address(&alias_ref.public_address)?;
        let created = self
            .session
            .create_contact(&alias_ref.public_address, correspondent)
            .await?;
        Ok(InternalRoute {
            correspondent_address: correspondent.to_string(),
            transport_address: HiddenTransportAddress::new(created.transport_address.expose()),
            existed: created.existed,
            provider_contact_id: created.provider_contact_id,
        })
    }
}

fn require_address(address: &str) -> Result<(), AliasterError> {
    let address = address.trim();
    if address.contains('@') && !address.is_empty() {
        Ok(())
    } else {
        Err(AliasterError::new(
            ErrorCode::AliasProviderError,
            "alias address is required",
        ))
    }
}
