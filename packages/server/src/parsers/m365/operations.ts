/**
 * What an audit record of Microsoft 365 is (ARCHITECTURE §4.7): its `Operation` gives the
 * `action` and `category`, and the outcome comes from the record (S17-09).
 *
 * Operations are compared without regard to case, with surrounding spaces and one final
 * period removed: Microsoft writes Entra ID activities with a period (`Add member to role.`,
 * the Purview activities page) and spells them with different capitals in different pages
 * (`Add user.` there, `Add User.` in the API reference's sample).
 *
 * | Operation | action | category |
 * | --- | --- | --- |
 * | `UserLoggedIn`, `UserLoginFailed` | `m365_signin` | authentication |
 * | `Add member to role.` / `Remove member from role.` | `m365_role_member_added` / `_removed` | iam |
 * | `Add user.`, `Update user.`, `Reset user password.` | `m365_user_created`, `m365_user_changed`, `m365_password_reset` | iam |
 * | `Disable Strong Authentication.` | `m365_mfa_disabled` | iam |
 * | `User deleted security info`, `Admin deleted security info` | `m365_mfa_method_removed` | iam |
 * | `New-InboxRule`, `Set-InboxRule` | `m365_inbox_rule_created`, `m365_inbox_rule_changed` | configuration |
 * | `UpdateInboxRules`, `Remove-InboxRule` | `m365_inbox_rules_updated`, `m365_inbox_rule_removed` | configuration |
 * | `Set-Mailbox` | `m365_mailbox_changed` | configuration |
 * | anything else | `other` | other |
 */
import type { EventCategory, Outcome } from '@centinela/shared';

export interface OperationKind {
  action: string;
  category: EventCategory;
}

export const SIGNIN_ACTION = 'm365_signin';

const OPERATIONS: ReadonlyMap<string, OperationKind> = new Map([
  ['userloggedin', { action: SIGNIN_ACTION, category: 'authentication' }],
  ['userloginfailed', { action: SIGNIN_ACTION, category: 'authentication' }],
  ['add member to role', { action: 'm365_role_member_added', category: 'iam' }],
  ['remove member from role', { action: 'm365_role_member_removed', category: 'iam' }],
  ['add user', { action: 'm365_user_created', category: 'iam' }],
  ['update user', { action: 'm365_user_changed', category: 'iam' }],
  ['reset user password', { action: 'm365_password_reset', category: 'iam' }],
  ['disable strong authentication', { action: 'm365_mfa_disabled', category: 'iam' }],
  ['user deleted security info', { action: 'm365_mfa_method_removed', category: 'iam' }],
  ['admin deleted security info', { action: 'm365_mfa_method_removed', category: 'iam' }],
  ['new-inboxrule', { action: 'm365_inbox_rule_created', category: 'configuration' }],
  ['set-inboxrule', { action: 'm365_inbox_rule_changed', category: 'configuration' }],
  ['updateinboxrules', { action: 'm365_inbox_rules_updated', category: 'configuration' }],
  ['remove-inboxrule', { action: 'm365_inbox_rule_removed', category: 'configuration' }],
  ['set-mailbox', { action: 'm365_mailbox_changed', category: 'configuration' }],
]);

const OTHER: OperationKind = { action: 'other', category: 'other' };

/** `Add member to role.` → `add member to role`. */
export function operationKey(operation: string): string {
  return operation.trim().replace(/\.$/, '').trim().toLowerCase();
}

export function classifyOperation(operation: string): OperationKind {
  return OPERATIONS.get(operationKey(operation)) ?? OTHER;
}

/**
 * `ResultStatus`: `Succeeded`, `PartiallySucceeded` or `Failed` in the schema, `True` or
 * `False` for Exchange admin activity, and `success` or `failed` in the reference's sample.
 */
export function outcomeOfStatus(status: string | undefined): Outcome {
  switch (status?.trim().toLowerCase()) {
    case 'succeeded':
    case 'success':
    case 'true':
      return 'success';
    case 'failed':
    case 'failure':
    case 'false':
      return 'failure';
    default:
      return 'unknown';
  }
}

/**
 * The outcome of a sign-in. Microsoft's schema: for Entra ID sign-in (STS logon) records,
 * `ResultStatus` "indicates only that the HTTP operation was successful; it doesn't mean
 * the logon was successful"; the logon failed when `LogonError` holds a reason, and
 * `ErrorCode` is the AADSTS code, `0` for a successful sign-in. `UserLoginFailed` is a
 * failure whatever the rest says.
 */
export function signinOutcome(input: {
  operation: string;
  logonError: string | undefined;
  errorCode: string | undefined;
}): Outcome {
  if (operationKey(input.operation) === 'userloginfailed') return 'failure';
  if (input.logonError !== undefined) return 'failure';
  if (input.errorCode !== undefined && input.errorCode.trim() !== '0') return 'failure';
  return 'success';
}
