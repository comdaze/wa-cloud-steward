# AWS permissions

## Summary and WA review modes

`summary`, `full review`, `quick review`, `pillar review`, and `lens review` do not require AWS IAM permissions when they use existing local scan files. Live framework refresh only requires outbound HTTPS access to public AWS documentation.

## Same-account scan

Use a dedicated temporary or federated scanner role. Do not use AdministratorAccess.

Required baseline:

1. Attach the AWS managed `ReadOnlyAccess` policy for the target partition.
   - AWS China: `arn:aws-cn:iam::aws:policy/ReadOnlyAccess`
   - Commercial AWS: `arn:aws:iam::aws:policy/ReadOnlyAccess`
2. Add only these write actions for the scanner's temporary empty marker stack:
   - `cloudformation:CreateStack`
   - `cloudformation:DeleteStack`
3. Scope the CloudFormation resource to stacks named `ssv2-*` where IAM resource-level support permits it, and restrict the role to approved accounts and Regions through the surrounding identity/session policy.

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

Organizations is optional for execution. It becomes useful when operating many accounts because it can provide account/OU inventory, consistent role deployment through StackSets, delegated security administration, and central governance. The CSV keeps `organization_id` and `organizational_unit` as optional metadata; neither field is used as a credential or authorization mechanism.

For large organizations, generate the CSV from an authorized Organizations inventory and review it before running. The scanner still verifies every profile/account mapping independently.
