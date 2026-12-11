// The policy models the server serves.

import type { Policy, PolicyType } from "@bitwarden/sdk-internal";

import { asOrganizationId, asPolicyId } from "../../tests/type-assertion-helpers";
import type { PolicyEntity } from "../entities";

/** `PolicyResponseModel`. */
export class PolicyResponse {
  object!: "policy";
  id!: string;
  organizationId!: string;
  type!: PolicyType;
  data!: Record<string, unknown> | null;
  enabled!: boolean;
  revisionDate!: string;

  static fromPolicy(policy: PolicyEntity): PolicyResponse {
    return {
      object: "policy",
      id: policy.id,
      organizationId: policy.organizationId,
      type: policy.type,
      data: policy.data,
      enabled: policy.enabled,
      revisionDate: policy.revisionDate,
    };
  }

  /** A served policy as a client stores it, as the SDK's policy sync handler does. */
  static toPolicy(response: PolicyResponse): Policy {
    return {
      id: asPolicyId(response.id),
      organizationId: asOrganizationId(response.organizationId),
      type: response.type,
      data: response.data === null ? undefined : JSON.stringify(response.data),
      enabled: response.enabled,
      revisionDate: response.revisionDate,
    };
  }
}
