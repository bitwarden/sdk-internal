use uuid::Uuid;

/// The kind of actor that owns a trust log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActorKind {
    /// A user account.
    User,
    /// An organization.
    Organization,
    /// A provider.
    Provider,
}

/// Identifies the owner of a trust log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ActorId {
    /// The kind of actor.
    pub kind: ActorKind,
    /// The id of the user, organization or provider.
    pub id: Uuid,
}
