import contextlib
import json
import os
import tempfile
from datetime import datetime, timezone

import constants as _C


class IamRoleLastUsedCache:
    """Persistent, cross-run cache of IAM role RoleLastUsed data, keyed by
    account. RoleLastUsed doesn't change fast enough to need a fresh
    get_role() call on every scan - a stale-by-a-day value is fine for an
    "is this role idle" check. Separate from utils/Checkpoint.py, which is
    scoped to one run and wiped on every fresh scan; this cache is meant to
    survive across runs, so it lives outside __fork/.

    The cache replaces an API answer, so a file that this user did not write,
    that others can modify, that belongs to another account, or whose recorded
    generation time is outside the TTL is ignored and the API is called instead.
    The age comes from the payload, not the file mtime, so touching the file
    cannot extend it.
    """
    DEFAULT_TTL_HOURS = 24
    FORMAT_VERSION = 2

    @staticmethod
    def _cacheFilePath(accountId):
        return os.path.join(_C.IAM_ROLE_CACHE_DIR, str(accountId), 'roles_last_used.json')

    @staticmethod
    def _trusted(path):
        """Owned by this user, a regular file, and not writable by group or others."""
        try:
            info = os.lstat(path)
        except OSError:
            return False
        if not os.path.isfile(path) or os.path.islink(path):
            return False
        if hasattr(os, 'getuid') and info.st_uid != os.getuid():
            return False
        return not info.st_mode & 0o022

    @staticmethod
    def load(accountId, ttlHours=DEFAULT_TTL_HOURS):
        path = IamRoleLastUsedCache._cacheFilePath(accountId)
        if not IamRoleLastUsedCache._trusted(path):
            return {}
        try:
            with open(path, 'r', encoding='utf-8') as f:
                raw = json.load(f)
        except (json.JSONDecodeError, OSError, UnicodeError):
            return {}
        if not isinstance(raw, dict) or raw.get('version') != IamRoleLastUsedCache.FORMAT_VERSION:
            return {}
        if str(raw.get('account_id')) != str(accountId):
            return {}
        try:
            generated = datetime.fromisoformat(raw['generated_at'])
        except (KeyError, TypeError, ValueError):
            return {}
        ageSeconds = (datetime.now(timezone.utc) - generated).total_seconds()
        if ageSeconds < 0 or ageSeconds > ttlHours * 3600:
            return {}
        roles = raw.get('roles')
        if not isinstance(roles, dict):
            return {}
        result = {}
        for roleName, entry in roles.items():
            if not isinstance(entry, dict):
                continue
            lastUsed = {}
            if entry.get('LastUsedDate'):
                try:
                    lastUsed['LastUsedDate'] = datetime.fromisoformat(entry['LastUsedDate'])
                except (TypeError, ValueError):
                    continue
            if entry.get('Region'):
                lastUsed['Region'] = entry['Region']
            result[roleName] = lastUsed
        return result

    @staticmethod
    def save(accountId, roleLastUsedByName):
        path = IamRoleLastUsedCache._cacheFilePath(accountId)
        directory = os.path.dirname(path)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        roles = {}
        for roleName, roleLastUsed in roleLastUsedByName.items():
            entry = {}
            lastUsedDate = (roleLastUsed or {}).get('LastUsedDate')
            if lastUsedDate:
                entry['LastUsedDate'] = lastUsedDate.isoformat()
            region = (roleLastUsed or {}).get('Region')
            if region:
                entry['Region'] = region
            roles[roleName] = entry
        payload = {
            'version': IamRoleLastUsedCache.FORMAT_VERSION,
            'account_id': str(accountId),
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'roles': roles,
        }
        # Write a private temporary file and rename it over the cache, so a planted
        # symlink at the cache path is replaced rather than followed.
        descriptor, temporary = tempfile.mkstemp(prefix='.roles_last_used.', dir=directory)
        try:
            with os.fdopen(descriptor, 'w', encoding='utf-8') as f:
                json.dump(payload, f)
            os.replace(temporary, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise
