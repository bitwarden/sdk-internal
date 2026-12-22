use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::encoding::int_enum;

/// The kind of actor that owns a trust log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum ActorKind {
    /// A user account.
    User,
    /// An organization.
    Organization,
    /// A provider.
    Provider,
}

int_enum!(ActorKind { User = 0, Organization = 1, Provider = 2 });

/// Identifies the owner of a trust log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(from = "(ActorKind, Uuid)", into = "(ActorKind, Uuid)")]
pub struct ActorId {
    /// The kind of actor.
    pub kind: ActorKind,
    /// The id of the user, organization or provider.
    pub id: Uuid,
}

impl From<(ActorKind, Uuid)> for ActorId {
    fn from((kind, id): (ActorKind, Uuid)) -> Self {
        Self { kind, id }
    }
}

impl From<ActorId> for (ActorKind, Uuid) {
    fn from(actor: ActorId) -> Self {
        (actor.kind, actor.id)
    }
}
