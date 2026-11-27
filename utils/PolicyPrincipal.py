"""
Shared helpers for evaluating wildcard / public principals in AWS resource
policies (S3 bucket policies, SQS queue policies, Glue Data Catalog resource
policies, Lambda function policies, ...).

IAM accepts a principal value either as a single string or as a list of
strings, so {"AWS": "*"} and {"AWS": ["*"]} grant identical access. Checks
must therefore never compare a principal value against "*" with ``==`` alone.

A statement is treated as public when it is an Allow statement whose
principal is a wildcard (or which uses NotPrincipal), and which is not
restricted by a recognised scoping Condition such as aws:PrincipalOrgID or
aws:SourceArn. Condition evaluation is deliberately conservative: anything
that cannot be shown to restrict the caller (IfExists / negated / ForAllValues
operators, values whose wildcards still match every caller such as "arn:*" or
"o-*", unrelated keys) is treated as NOT scoping, so
the check errs toward reporting public access rather than hiding it.

Known limitation: Deny statements are not used to subtract from Allow
statements. A policy that pairs a public Allow with a broad Deny may still be
reported as public.
"""
import fnmatch
import json
import re

# Condition keys that bind the caller to a known account, organisation,
# source resource or network path. Compared case-insensitively.
SCOPING_CONDITION_KEYS = frozenset(k.lower() for k in (
    'aws:PrincipalOrgID',
    'aws:PrincipalOrgPaths',
    'aws:PrincipalAccount',
    'aws:PrincipalArn',
    'aws:SourceAccount',
    'aws:SourceArn',
    'aws:SourceOwner',
    'aws:SourceOrgID',
    'aws:SourceOrgPaths',
    'aws:SourceVpc',
    'aws:SourceVpce',
))

# Positive-match operators that restrict the key to a known set of values.
# Negated operators, IfExists variants and ForAllValues are excluded because
# they can evaluate to true for callers that do not carry the key at all.
SCOPING_OPERATORS = frozenset(o.lower() for o in (
    'StringEquals',
    'StringEqualsIgnoreCase',
    'StringLike',
    'ArnEquals',
    'ArnLike',
))


def parsePolicy(doc):
    """Return the policy as a dict, or None if it cannot be parsed."""
    if isinstance(doc, (str, bytes)):
        if not doc:
            return None
        try:
            doc = json.loads(doc)
        except (ValueError, TypeError):
            return None
    return doc if isinstance(doc, dict) else None


def iterStatements(doc):
    """Return the list of statement dicts in a policy (str or dict)."""
    policy = parsePolicy(doc)
    if policy is None:
        return []
    stmts = policy.get('Statement', [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return []
    return [s for s in stmts if isinstance(s, dict)]


def _asList(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def principalIsWildcard(principal):
    """
    True if the Principal grants access to any identity:
    "*", {"AWS": "*"}, {"AWS": ["*"]}, {"AWS": ["arn:...", "*"]}, and the same
    for any other principal type key.
    """
    if principal == '*':
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if '*' in _asList(value):
                return True
    return False


_ACCOUNT_KEYS = frozenset(('aws:principalaccount', 'aws:sourceaccount', 'aws:sourceowner', 'kms:calleraccount'))
_ARN_KEYS = frozenset(('aws:principalarn', 'aws:sourcearn'))
_ORG_ID_KEYS = frozenset(('aws:principalorgid', 'aws:sourceorgid'))
_ORG_PATH_KEYS = frozenset(('aws:principalorgpaths', 'aws:sourceorgpaths'))
_ACCOUNT_RE = re.compile(r'^\d{12}$')
_ORG_ID_RE = re.compile(r'^o-[a-z0-9]{10,32}$')
_ORG_PATH_RE = re.compile(r'^o-[a-z0-9]{10,32}/')
_VPC_RE = re.compile(r'^vpc-[0-9a-f]+$')
_VPCE_RE = re.compile(r'^vpce-[0-9a-f]+$')


def _hasWildcard(value):
    return '*' in value or '?' in value


def _arnNarrows(value):
    """True if an ARN pattern pins one account, or one named global resource (S3)."""
    parts = value.split(':', 5)
    if len(parts) < 6 or parts[0] != 'arn':
        return False
    account = parts[4]
    if account:
        return bool(_ACCOUNT_RE.match(account))
    # No account field (arn:aws:s3:::bucket/key): the resource name must be literal.
    name = re.split(r'[/:]', parts[5], maxsplit=1)[0]
    return bool(name) and not _hasWildcard(name) and not _hasWildcard(parts[2]) and parts[2] != ''


def _valueNarrows(key, value):
    """
    True if a condition value restricts the caller to something specific.

    A wildcard that still matches every caller ("arn:*", "o-*", "1234*") does
    not narrow anything, so account, organization, VPC and ARN keys must carry a
    complete identifier (ARN patterns must fix the account).
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    value = str(value)
    if value == '' or set(value) <= {'*', '?'}:
        return False
    if key in _ACCOUNT_KEYS:
        return bool(_ACCOUNT_RE.match(value))
    if key in _ORG_ID_KEYS:
        return bool(_ORG_ID_RE.match(value))
    if key in _ORG_PATH_KEYS:
        return bool(_ORG_PATH_RE.match(value))
    if key == 'aws:sourcevpc':
        return bool(_VPC_RE.match(value))
    if key == 'aws:sourcevpce':
        return bool(_VPCE_RE.match(value))
    if key in _ARN_KEYS or value.startswith('arn:'):
        return _arnNarrows(value)
    return True


def conditionScopes(condition, extraKeys=None, onlyKeys=None):
    """
    True if the Condition block contains at least one positive-match operator
    on a scoping key with a concrete (non-wildcard) value.

    extraKeys: optional iterable of additional service-specific scoping keys
    (e.g. 'kms:CallerAccount'), compared case-insensitively.
    onlyKeys: optional iterable that replaces the default scoping keys, for a
    check that accepts a narrower set (compared case-insensitively).
    """
    if not isinstance(condition, dict):
        return False
    if onlyKeys is not None:
        scopingKeys = frozenset(str(k).lower() for k in onlyKeys)
    else:
        scopingKeys = SCOPING_CONDITION_KEYS
    if extraKeys:
        scopingKeys = scopingKeys | {str(k).lower() for k in extraKeys}
    for operator, block in condition.items():
        if not isinstance(block, dict) or not isinstance(operator, str):
            continue
        op = operator.lower()
        if op.startswith('forallvalues:'):
            continue
        if op.startswith('foranyvalue:'):
            op = op[len('foranyvalue:'):]
        if op not in SCOPING_OPERATORS:
            continue
        for key, value in block.items():
            name = str(key).lower()
            if name not in scopingKeys:
                continue
            values = _asList(value)
            # One unrestricted value in the list opens the statement to everyone.
            if values and all(_valueNarrows(name, v) for v in values):
                return True
    return False


def statementIsPublic(statement):
    """
    True if the statement is an Allow that applies to any principal and is not
    restricted by a scoping Condition.
    """
    if not isinstance(statement, dict):
        return False
    if str(statement.get('Effect', '')).lower() != 'allow':
        return False
    # Allow + NotPrincipal grants access to everyone except the listed principals.
    wildcard = principalIsWildcard(statement.get('Principal')) or 'NotPrincipal' in statement
    if not wildcard:
        return False
    return not conditionScopes(statement.get('Condition'))


def statementAllowsAction(statement, targetActions):
    """
    True if the statement's Action (or NotAction) covers any of targetActions,
    honouring IAM wildcards (e.g. "s3:*", "*", "s3:Get*"). Case-insensitive.
    """
    targets = [t.lower() for t in targetActions]

    if 'NotAction' in statement:
        excluded = [str(a).lower() for a in _asList(statement.get('NotAction'))]
        return any(not any(fnmatch.fnmatchcase(t, p) for p in excluded) for t in targets)

    patterns = [str(a).lower() for a in _asList(statement.get('Action'))]
    return any(fnmatch.fnmatchcase(t, p) for t in targets for p in patterns)


def policyIsPublic(doc, targetActions=None):
    """
    True if any statement in the policy is public. If targetActions is given,
    the public statement must also allow at least one of those actions.
    """
    for stmt in iterStatements(doc):
        if not statementIsPublic(stmt):
            continue
        if targetActions is None or statementAllowsAction(stmt, targetActions):
            return True
    return False
