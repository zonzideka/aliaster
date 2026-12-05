//! Identity lifecycle state machine. Six states, nine allowed edges.

use crate::error::{AliasterError, ErrorCode};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Identity lifecycle state. Serialized as `CREATED`, `ACTIVE`, and so on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityState {
    Created,
    Active,
    Compromised,
    Disabled,
    Rotated,
    Retired,
}

impl IdentityState {
    pub const ALL: [Self; 6] = [
        Self::Created,
        Self::Active,
        Self::Compromised,
        Self::Disabled,
        Self::Rotated,
        Self::Retired,
    ];

    pub fn is_usable(self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_offline(self) -> bool {
        matches!(
            self,
            Self::Compromised | Self::Disabled | Self::Rotated | Self::Retired
        )
    }

    pub fn is_restorable(self) -> bool {
        matches!(self, Self::Compromised | Self::Disabled)
    }

    pub fn requires_alias_disable(self) -> bool {
        matches!(self, Self::Compromised | Self::Disabled)
    }

    /// The nine edges in `ALLOWED_LIFECYCLE_TRANSITIONS`.
    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Created, Self::Active)
                | (Self::Created, Self::Retired)
                | (Self::Active, Self::Compromised)
                | (Self::Active, Self::Disabled)
                | (Self::Compromised, Self::Active)
                | (Self::Compromised, Self::Disabled)
                | (Self::Disabled, Self::Active)
                | (Self::Disabled, Self::Rotated)
                | (Self::Rotated, Self::Retired)
        )
    }

    pub fn transition(self, target: Self) -> Result<Self, AliasterError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(AliasterError::new(
                ErrorCode::InvalidLifecycleTransition,
                format!("cannot transition identity {self} → {target}"),
            ))
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AliasterError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "CREATED" => Ok(Self::Created),
            "ACTIVE" => Ok(Self::Active),
            "COMPROMISED" => Ok(Self::Compromised),
            "DISABLED" => Ok(Self::Disabled),
            "ROTATED" => Ok(Self::Rotated),
            "RETIRED" => Ok(Self::Retired),
            _ => Err(AliasterError::config(format!(
                "identity state must be one of CREATED, ACTIVE, COMPROMISED, DISABLED, ROTATED, RETIRED; got {raw:?}"
            ))),
        }
    }
}

impl fmt::Display for IdentityState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Created => "CREATED",
            Self::Active => "ACTIVE",
            Self::Compromised => "COMPROMISED",
            Self::Disabled => "DISABLED",
            Self::Rotated => "ROTATED",
            Self::Retired => "RETIRED",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::IdentityState;

    const EDGES: [(IdentityState, IdentityState); 9] = [
        (IdentityState::Created, IdentityState::Active),
        (IdentityState::Created, IdentityState::Retired),
        (IdentityState::Active, IdentityState::Compromised),
        (IdentityState::Active, IdentityState::Disabled),
        (IdentityState::Compromised, IdentityState::Active),
        (IdentityState::Compromised, IdentityState::Disabled),
        (IdentityState::Disabled, IdentityState::Active),
        (IdentityState::Disabled, IdentityState::Rotated),
        (IdentityState::Rotated, IdentityState::Retired),
    ];

    #[test]
    fn exactly_nine_transition_edges() {
        let mut allowed = 0;
        for source in IdentityState::ALL {
            for target in IdentityState::ALL {
                if source.can_transition_to(target) {
                    allowed += 1;
                    assert!(
                        EDGES.contains(&(source, target)),
                        "unexpected edge {source} -> {target}"
                    );
                    assert_eq!(source.transition(target).unwrap(), target);
                } else {
                    assert!(source.transition(target).is_err());
                }
            }
        }
        assert_eq!(allowed, 9);
        assert!(IdentityState::Retired.is_offline());
        assert!(!IdentityState::Retired.is_restorable());
        assert!(IdentityState::Active.is_usable());
        assert!(IdentityState::Compromised.requires_alias_disable());
        assert!(!IdentityState::Retired.requires_alias_disable());
        assert!(!IdentityState::Active.can_transition_to(IdentityState::Retired));
        assert!(!IdentityState::Retired.can_transition_to(IdentityState::Active));
    }
}
