//! Data models for the policy domain.

use std::{any::TypeId, collections::HashMap};

use bitwarden_core::OrganizationId;
use bitwarden_organizations::{
    OrganizationUserStatusType, OrganizationUserType, ProfileOrganization,
};
use serde::{Deserialize, Serialize};

use crate::{Policy, PolicyDefinition, policy_type::PolicyDataType};

/// A minimal set of data for a user in an organization. This provides
/// the context needed to evaluate the policies that are applied to the
/// user.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct OrganizationUserPolicyContext {
    /// The organization's unique ID.
    pub id: OrganizationId,
    /// The user's membership status in the organization.
    pub status: OrganizationUserStatusType,
    /// The user's role within the organization.
    pub role: OrganizationUserType,
    /// Whether the organization is enabled.
    pub enabled: bool,
    /// Whether the organization's plan supports policies.
    pub use_policies: bool,
    /// Whether the user is acting on behalf of a provider
    /// that manages the organization.
    pub is_provider_user: bool,
}

impl From<&ProfileOrganization> for OrganizationUserPolicyContext {
    /// Builds the policy context from an organization in SDK state, using the same fields the
    /// TypeScript clients map from their `Organization` model.
    fn from(organization: &ProfileOrganization) -> Self {
        Self {
            id: organization.details.id,
            status: organization.membership.status.clone(),
            role: organization.membership.r#type.clone(),
            enabled: organization.details.enabled,
            use_policies: organization.plan.use_policies,
            is_provider_user: organization.membership.is_provider_user,
        }
    }
}

/// A per-organization enforcement decision for a single policy type.
///
/// Unlike [`Policy`] (the server-side record), this carries only the
/// fields relevant to an enforcement decision: `enforced` reflects the
/// user-specific evaluation rather than the policy's raw `enabled` flag, and
/// `data` is strongly typed via [`PolicyDefinition::Data`].
///
/// `data` is always populated. It is [`Default::default()`] whenever the policy
/// is not enforced against the user, when no matching policy is found, or when
/// the policy record's data could not be parsed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PolicyDecision<P: PolicyDefinition> {
    /// The organization this enforcement decision is for.
    pub organization_id: OrganizationId,
    /// The policy data, if any.
    pub data: P::Data,
    /// Whether the policy should be enforced against the current user for this
    /// organization.
    pub enforced: bool,
}

impl<P: PolicyDefinition> PolicyDecision<P> {
    /// The decision for an organization that has no matching policy: not
    /// enforced, with [`Default`] data.
    pub(crate) fn not_enforced(organization_id: OrganizationId) -> Self {
        Self {
            organization_id,
            data: Default::default(),
            enforced: false,
        }
    }

    /// Consumes this decision into its FFI-friendly form, erasing the
    /// strongly-typed `data` into a [`PolicyDataType`] via [`PolicyDefinition::to_erased`].
    pub(crate) fn into_erased(self, policy: &P) -> PolicyDecisionErased {
        PolicyDecisionErased {
            organization_id: self.organization_id,
            data: policy.to_erased(self.data),
            enforced: self.enforced,
        }
    }
}

/// The FFI-facing counterpart of the native `PolicyDecision`, with its
/// strongly-typed `data` erased to [`PolicyDataType`] so it can cross the
/// binding boundary.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct PolicyDecisionErased {
    /// The organization this enforcement decision is for.
    pub organization_id: OrganizationId,
    /// The policy data, if any.
    pub data: PolicyDataType,
    /// Whether the policy is being enforced against the current user for this
    /// organization.
    pub enforced: bool,
}

/// A [`Policy`] resolved against the concrete [`PolicyDefinition`] that handles it.
///
/// This is the typed domain value the untyped wire [`Policy`] transforms into at
/// the boundary: the `r#type` discriminant has been matched and the untyped `data`
/// blob parsed into [`PolicyDefinition::Data`], so a policy can only ever be paired
/// with its own data type.
///
/// Note: despite the `View` suffix, this is internal enforcement machinery, not a
/// client-facing DTO. It is generic over the `pub(crate)` [`PolicyDefinition`] trait
/// and stays `pub(crate)`. This inverts the `Cipher`/`CipherView` convention (where
/// the `View` is the client-facing type) — a deliberate, documented divergence.
pub(crate) struct PolicyView<P: PolicyDefinition> {
    organization_id: OrganizationId,
    enabled: bool,
    data: P::Data,
}

impl<P: PolicyDefinition> PolicyView<P> {
    /// Resolves `view` against `policy`, returning `Some` only when the view is
    /// the type handled by `policy`.
    ///
    /// Deserializes the untyped `data` blob into `P::Data`, falling back to
    /// [`Default`] (with a warning) when it is absent or fails to parse.
    ///
    /// By default, a single unrecognised value within `P::Data` will fail
    /// parsing of the entire struct. Individual policies should provide their
    /// own handling at the field level if this is unacceptable.
    pub(crate) fn resolve(policy: &P, view: &Policy) -> Option<Self> {
        if view.r#type != policy.policy_type() {
            return None;
        }

        let data = match view.data.as_deref() {
            Some(raw) => serde_json::from_str(raw).unwrap_or_else(|e| {
                if TypeId::of::<P::Data>() == TypeId::of::<()>() {
                    // Any non-null value will fail to deserialize to ().
                    // This is a separate case to receiving malformed data - log it separately.
                    tracing::debug!(
                        policy_type = ?policy.policy_type(),
                        organization_id = %view.organization_id,
                        "Ignoring unexpected data for a policy type that models none"
                    );
                } else {
                    tracing::warn!(
                        policy_type = ?policy.policy_type(),
                        organization_id = %view.organization_id,
                        "Failed to parse policy data, falling back to default: {e}"
                    );
                }
                Default::default()
            }),
            None => Default::default(),
        };

        Some(Self {
            organization_id: view.organization_id,
            enabled: view.enabled,
            data,
        })
    }

    /// Consumes the resolved view into a [`PolicyDecision`], evaluating whether
    /// `policy` is enforced against the user.
    ///
    /// Pass in all organization contexts for this user; the specific context is looked
    /// up by this method so that a mismatch between policy and organization is not possible.
    /// If no context is present for the organization, the policy is enforced by default
    /// (err on the side of enforcement).
    pub(crate) fn into_enforced(
        self,
        policy: &P,
        organization_user_policy_contexts: &HashMap<OrganizationId, &OrganizationUserPolicyContext>,
    ) -> PolicyDecision<P> {
        let context = organization_user_policy_contexts.get(&self.organization_id);

        let enforced = self.enabled
            && context.is_none_or(|ctx| {
                ctx.enabled
                    && ctx.use_policies
                    && policy.enforced_statuses().contains(&ctx.status)
                    && !policy.exempt_roles().contains(&ctx.role)
                    && !(ctx.is_provider_user && policy.exempt_providers())
            });

        if enforced {
            PolicyDecision {
                organization_id: self.organization_id,
                data: self.data,
                enforced,
            }
        } else {
            PolicyDecision::not_enforced(self.organization_id)
        }
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_organizations::{
        OrganizationDetails, OrganizationMembership, OrganizationPlan, ProfileOrganization,
    };

    use super::*;

    #[test]
    fn context_from_profile_organization() {
        let id = OrganizationId::new_v4();
        let organization = ProfileOrganization {
            details: OrganizationDetails {
                id,
                enabled: false,
                ..Default::default()
            },
            plan: OrganizationPlan {
                use_policies: true,
                ..Default::default()
            },
            membership: OrganizationMembership {
                status: OrganizationUserStatusType::Accepted,
                r#type: OrganizationUserType::Admin,
                is_provider_user: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let context = OrganizationUserPolicyContext::from(&organization);

        assert_eq!(context.id, id);
        assert_eq!(context.status, OrganizationUserStatusType::Accepted);
        assert_eq!(context.role, OrganizationUserType::Admin);
        assert!(!context.enabled);
        assert!(context.use_policies);
        assert!(context.is_provider_user);
    }
}
