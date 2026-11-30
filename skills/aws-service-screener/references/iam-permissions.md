# AWS permissions

## Summary and WA review modes

`summary`, `full review`, `quick review`, `pillar review`, and `lens review` do not require AWS IAM permissions when they use existing local scan files. Live framework refresh only requires outbound HTTPS access to public AWS documentation.

## Same-account scan

Use a dedicated temporary or federated scanner role. Do not use AdministratorAccess.

Required baseline:

1. Attach the AWS managed `ReadOnlyAccess` policy for the target partition.
   - AWS China: `arn:aws-cn:iam::aws:policy/ReadOnlyAccess`
   - Commercial AWS: `arn:aws:iam::aws:policy/ReadOnlyAccess`
2. Add the two read-only actions the scanner calls that `ReadOnlyAccess` omits:
   - `glue:GetConnections`, for the Glue connection checks, scoped to the account's `catalog` and `connection/*`. AWS leaves it out of `ReadOnlyAccess` because the response can contain connection passwords. The scanner always passes `HidePassword=true`, but IAM cannot enforce that, so the role can read Glue connection passwords. Without it, those checks are reported as not evaluated.
   - `cur:DescribeReportDefinitions`, for the Cost and Usage Report check (commercial partition only). It has no resource-level permissions.
   A static audit of every API call the scanner makes (late 2026-11) found no other read missing from `ReadOnlyAccess`.
3. Add only these write actions for the scanner's temporary empty marker stack:
   - `cloudformation:CreateStack`
   - `cloudformation:DeleteStack`
4. Scope the CloudFormation resource to stacks named `ssv2-*` where IAM resource-level support permits it, and restrict the role to approved accounts and Regions through the surrounding identity/session policy.

The marker template creates no resources. The scanner deletes the stack in a `finally` block. CloudFormation and CloudTrail retain audit history after deletion.

Some optional checks can still report unavailable APIs, unsupported China features, support-plan restrictions, or explicit denies. Treat those as reduced coverage rather than granting broader permissions automatically.

## Profile-based batch scan

Each CSV row names an AWS shared-config profile. The profile may represent:

- direct temporary credentials for that account, or
- an assume-role profile configured in `~/.aws/config` with `role_arn` and `source_profile`/credential process.

Do not place access keys, session tokens, passwords, or external IDs in the CSV manifest.

The batch launcher verifies that each profile resolves to the declared 12-digit account and `aws`/`aws-cn` partition before scanning.

## Cross-account role model

AWS Organizations is not required. For an assume-role profile:

- the source principal needs `sts:AssumeRole` only on the declared target scanner role;
- the target role trust policy should name that source principal and use an ExternalId where appropriate;
- the target scanner role receives the same `ReadOnlyAccess` plus temporary marker-stack permissions described above.

Do not grant `sts:AssumeRole` on `*`. Do not grant `iam:PassRole` unless a separately approved feature actually needs it.

## Organizations

Organizations is optional for execution. It becomes useful when operating many accounts because it can provide account/OU inventory, consistent role deployment through StackSets, delegated security administration, and central governance. The account CSV keeps `organization_id` and `organizational_unit` as optional metadata; neither field is used as a credential or authorization mechanism.

## Organization scan

`scripts/run_org_scan.py` uses one source profile per organization, normally an IAM Identity Center permission set in the management or Organizations delegated-administrator account.

The source permission set needs only:

- `organizations:DescribeOrganization` and `organizations:ListAccounts`;
- `organizations:ListParents` when the manifest filters by `organizational_units`;
- `sts:AssumeRole` on the member scanner role, for example `arn:aws-cn:iam::*:role/ServiceScreenerRole`, or an explicit list of role ARNs.

It does not need `ReadOnlyAccess`, AdministratorAccess, or any AWS managed policy, and it cannot read resources in the source account itself. Assign it only in the source account.

Deploying the member role (StackSets, or the separate management-account stack) uses a different management-account or StackSets delegated-administrator identity; the source permission set cannot deploy anything. `usecases/organization-scan/README.zh-CN.md` has the exact inline policy, the `sso-admin` commands that create and assign it, the `[sso-session]` config for China and commercial start URLs, and how to find the `AWSReservedSSO_*` source role ARN pattern.

Each member account needs the `ServiceScreenerRole` from `usecases/organization-scan/service-screener-role.yml`: `ReadOnlyAccess`, the two extra reads above, a deny on data reads the scanner never makes, the `ssv2-*` marker-stack exception, and a trust policy limited to the source role pattern and `aws:PrincipalOrgID`. Member accounts cannot read the organization's service control policies, so SCP checks are reported as not evaluated there; evaluate them in the management account.

Credential handling:

- The runner never assumes all roles up front. Each account worker uses a generated shared-config assume-role profile (`source_profile` + `role_arn`). Botocore resolves it into a refreshable provider that obtains the role session when the worker starts and renews it before expiry.
- Role chaining caps every target session at 3,600 seconds. Do not raise `MaxSessionDuration` to work around it; refresh already covers long scans as long as the source Identity Center session stays valid.
- The generated config is a private temporary copy of the user's AWS config plus profile definitions. It contains no credential values and is deleted when the run ends.
- The management account is excluded by default because service-managed StackSets do not deploy the role there. Use `management_account=assume-role` only after deploying the role there separately, or scan it as a normal account-batch row with its own read-only permission set.
- `--discover-only` calls only STS and Organizations read APIs. `--dry-run` calls nothing.
