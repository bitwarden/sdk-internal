// How the server reads the policies it holds, for every service that enforces one.

import { PolicyType } from "@bitwarden/sdk-internal";

import type { Database } from "./database";
import type { PolicyEntity } from "./entities";

/** The organization's policy of `type`, if an admin saved one. */
export function policyOf(
  db: Database,
  organizationId: string,
  type: PolicyType,
): PolicyEntity | undefined {
  const [policy] = db.policies.filter(
    (candidate) => candidate.organizationId === organizationId && candidate.type === type,
  );

  return policy;
}

/** The organization's policy of `type`, if it is enabled. */
export function enabledPolicyOf(
  db: Database,
  organizationId: string,
  type: PolicyType,
): PolicyEntity | undefined {
  const policy = policyOf(db, organizationId, type);

  return policy?.enabled === true ? policy : undefined;
}

/**
 * Whether the organization's account recovery policy enrolls members automatically, which is the
 * `autoEnrollEnabled` setting of an enabled `ResetPassword` policy.
 */
export function isAccountRecoveryAutoEnrollEnabled(db: Database, organizationId: string): boolean {
  return (
    enabledPolicyOf(db, organizationId, PolicyType.ResetPassword)?.data?.autoEnrollEnabled === true
  );
}
