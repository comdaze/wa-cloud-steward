import functools
import re

## Resolves the placeholders in reporter.json `remediation` commands against the
## identifier strings the Reporter already tracks per finding.
##
## Placeholders are documented in docs/RemediationEnrichmentInstructions.md:
##   {ResourceArn} {ResourceId} {ResourceName} {Region} {AccountId}
##
## The identifiers come from each service's advise(), so their shape is per
## service rather than uniform. Every shape observed in a real full-account scan:
##
##   Bucket::my-bucket                    prefix::name        (most common)
##   Ecs::Cluster::default                prefix::type::name
##   Route53::HostedZone=example.com      prefix::key=value
##   ACM::arn:aws:acm:...:certificate/x   prefix::arn
##   61900f07-b52b-4a4f-...               bare (kms key ids)
##
## Anything unresolvable is deliberately LEFT AS THE LITERAL PLACEHOLDER rather
## than blanked or guessed: a visible `{ResourceArn}` tells the operator "fill
## this in", whereas a silently-empty flag would produce a command that looks
## runnable but is wrong. See resolve() for the full contract.

PLACEHOLDER_RE = re.compile(r'\{(ResourceArn|ResourceId|ResourceName|Region|AccountId)\}')
# Characters shlex.quote() leaves unquoted: substituting them cannot change the command.
SHELL_SAFE_VALUE_RE = re.compile(r'[A-Za-z0-9_@%+=:,./-]+')

## Identifiers with one of these segments anywhere are labels for an
## account/region-wide finding, not a resource. Substituting them would produce
## a command aimed at a resource literally named "General" or "Account".
AGGREGATE_SEGMENTS = frozenset(['general', 'account'])

## The other aggregate identifiers the services' advise() methods emit as
## literal keys (compared case-insensitively). tests/test_remediation_identifiers.py
## fails when a service adds a literal key that is not covered here.
AGGREGATE_IDENTIFIERS = frozenset(i.lower() for i in (
    'Bedrock::AgentCore',
    'Bedrock::ServiceLimits',
    'ComputeOptimizer',
    'CostExplorer',
    'DataCatalog::Settings',
    'DynamoDb::Generic',
    'EBS::Snapshots',
    'EC2::Regional',
    'Macie',
))

## Services whose identifiers carry `Key=value` (Route53::HostedZone=example.com,
## mysql::DBInstanceIdentifier=db1). Elsewhere "=" is part of the name, as in a
## secret called "team=x", and must not be split off.
KEY_VALUE_SERVICES = frozenset(['route53', 'rds'])
## Keys of those identifiers that name a Region-wide finding, not a resource.
AGGREGATE_KEYS = frozenset(['resolver'])

## Services whose ARN is `arn:{partition}:{service}:{region}:{account}:{name}`,
## i.e. the resource part is the bare name with no type prefix. Only these can
## have an ARN derived from a name; anything else (a type/name or type:name
## layout) would need per-resource knowledge the scanner does not record, so it
## stays unresolved rather than being guessed.
##
## Keyed by the reporter service directory name.
FLAT_ARN_SERVICES = {
    'sns': 'sns',
    'sqs': 'sqs',
}

## Services whose ARN carries a `{type}/{name}` resource part that is fixed for
## every resource the scanner reports, so it is safely derivable.
TYPED_ARN_SERVICES = {
    'stepfunctions': ('states', 'stateMachine'),
}


def arnResourceName(arn):
    """
    Pull the resource name out of an ARN.

    The resource part is everything after the fifth colon, and it may be
    `name`, `type/name` or `type:name` depending on the service - so an SNS
    topic arn ends `:mytopic` while an ACM one ends `/54b2f94a`. Splitting on
    only one of the two separators silently returns the whole resource part.
    """
    parts = arn.split(':', 5)
    if len(parts) < 6:
        return None

    resource = parts[5]
    for separator in ('/', ':'):
        if separator in resource:
            resource = resource.rsplit(separator, 1)[-1]

    return resource or None


def splitIdentifier(identifier, service=None):
    """
    Split a Reporter identifier into (name, arn).

    Returns (None, None) when the identifier names no single resource - either
    it is an aggregate label such as `Cloudtrail::General` or `EBS::Snapshots`,
    or it is empty. `service` (the reporter service directory name) decides
    whether a `Key=value` segment is split.
    """
    if not identifier or not isinstance(identifier, str):
        return None, None

    ## Full ARN, with or without a display prefix.
    if identifier.startswith('arn:'):
        return arnResourceName(identifier), identifier

    if '::arn:' in identifier:
        arn = identifier.split('::', 1)[1]
        return arnResourceName(arn), arn

    if identifier.lower() in AGGREGATE_IDENTIFIERS:
        return None, None
    segments = identifier.split('::')
    if any(segment.lower() in AGGREGATE_SEGMENTS for segment in segments):
        return None, None

    ## Take the last :: segment, so `Ecs::Cluster::default` yields `default`.
    tail = segments[-1]

    ## `HostedZone=example.com` -> `example.com`, for the services that use it.
    if service in KEY_VALUE_SERVICES and '=' in tail:
        key, tail = tail.split('=', 1)
        if key.lower() in AGGREGATE_KEYS:
            return None, None

    if not tail:
        return None, None

    return tail, None


## Endpoint domain per partition, for the URLs the scanner derives. A partition
## not listed here leaves the value unresolved instead of guessing a domain.
PARTITION_DNS_SUFFIX = {
    'aws': 'amazonaws.com',
    'aws-cn': 'amazonaws.com.cn',
    'aws-us-gov': 'amazonaws.com',
}


@functools.lru_cache(maxsize=None)
def partitionForRegion(region):
    """The partition a Region belongs to (aws, aws-cn, ...), or None when unknown.

    Unlike utils.AwsPartition.get_partition this never falls back to 'aws', so an
    unknown Region (e.g. GLOBAL) leaves the derived value as a placeholder.
    """
    if not region:
        return None
    from botocore.exceptions import UnknownRegionError
    from botocore.session import Session
    try:
        return Session().get_partition_for_region(region)
    except (UnknownRegionError, ValueError):
        return None


def buildArn(service, name, region, accountId, partition=None):
    """
    Derive an ARN from a resource name, for the services where the ARN layout is
    fixed and therefore safe to construct. Returns None otherwise.

    The partition comes from the Region unless given: arn:aws-cn:... in AWS China.
    """
    if not name or not region or not accountId:
        return None

    partition = partition or partitionForRegion(region)
    if not partition:
        return None

    if service in FLAT_ARN_SERVICES:
        return 'arn:{}:{}:{}:{}:{}'.format(
            partition, FLAT_ARN_SERVICES[service], region, accountId, name)

    if service in TYPED_ARN_SERVICES:
        awsService, resourceType = TYPED_ARN_SERVICES[service]
        return 'arn:{}:{}:{}:{}:{}/{}'.format(
            partition, awsService, region, accountId, resourceType, name)

    return None


def buildQueueUrl(name, region, accountId):
    """
    SQS commands take --queue-url, not a name or an ARN, and the URL is fully
    determined by region/account/name.
    """
    if not name or not region or not accountId:
        return None

    suffix = PARTITION_DNS_SUFFIX.get(partitionForRegion(region))
    if not suffix:
        return None

    return 'https://sqs.{}.{}/{}/{}'.format(region, suffix, accountId, name)


def resolve(command, identifier, region=None, accountId=None, service=None):
    """
    Substitute placeholders in a remediation command for one affected resource.

    Unresolvable placeholders are left verbatim. That is deliberate: the
    reporter data declares which identifier belongs in each slot, and where the
    scanner cannot supply it, a visible {ResourceArn} tells the operator to fill
    it in - whereas substituting a bare name into --topic-arn would produce a
    command that looks runnable and fails.

    `service` is the reporter service directory name. When given, ARNs and SQS
    queue URLs are derived for the services whose layout is fixed.

    Returns (resolvedCommand, unresolvedPlaceholders).
    """
    if not command:
        return '', []

    name, arn = splitIdentifier(identifier, service)

    if arn is None and service:
        arn = buildArn(service, name, region, accountId)

    ## SQS is the one service whose commands take neither a name nor an ARN.
    ## Without a derivable URL the slot stays a placeholder: a bare queue name in
    ## --queue-url would look runnable but fail.
    resourceId = name
    if service == 'sqs':
        resourceId = buildQueueUrl(name, region, accountId)

    values = {
        'ResourceName': name,
        'ResourceId': resourceId,
        'ResourceArn': arn,
        'Region': region,
        'AccountId': accountId,
    }

    unresolved = []

    def sub(match):
        key = match.group(1)
        value = values.get(key)
        # Values come from the scanned account and land in a copy-and-run shell
        # command, so only shell-inert characters are substituted; anything else
        # stays a visible placeholder for the operator to fill in.
        if value and SHELL_SAFE_VALUE_RE.fullmatch(str(value)):
            return value
        unresolved.append(key)
        return match.group(0)

    return PLACEHOLDER_RE.sub(sub, command), unresolved


def placeholdersIn(command):
    """List the distinct placeholders a command uses, in first-appearance order."""
    if not command:
        return []

    seen = []
    for name in PLACEHOLDER_RE.findall(command):
        if name not in seen:
            seen.append(name)

    return seen
