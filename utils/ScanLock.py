"""Cross-process exclusive lock for Service Screener shared output paths."""

import os
from pathlib import Path


class ScanLockError(RuntimeError):
    pass


class ScanLock:
    def __init__(self, repository, inherited_env='SERVICE_SCREENER_LOCK_HELD'):
        self.repository = Path(repository).resolve()
        self.path = self.repository / '.service-screener.lock'
        self.inherited_env = inherited_env
        self.handle = None
        self.inherited = os.environ.get(inherited_env) == '1'

    def acquire(self):
        if self.inherited:
            # The environment variable alone is not proof: honour it only while a
            # parent process really holds the lock, otherwise lock normally.
            if self._held_elsewhere():
                return self
            self.inherited = False
        # Never follow a planted symlink, and change the mode of the opened file only.
        flags = os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
        descriptor = os.open(str(self.path), flags, 0o600)
        if os.fstat(descriptor).st_size == 0:
            os.write(descriptor, b'0')
            os.lseek(descriptor, 0, os.SEEK_SET)
        if hasattr(os, 'fchmod'):
            os.fchmod(descriptor, 0o600)
        else:
            os.chmod(str(self.path), 0o600)
        self.handle = os.fdopen(descriptor, 'r+')
        try:
            self._lock_nonblocking()
        except Exception:
            self.handle.close()
            self.handle = None
            raise
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write(str(os.getpid()))
        self.handle.flush()
        return self

    def _held_elsewhere(self):
        """True if another open handle currently holds the lock file."""
        if not self.path.is_file():
            return False
        probe = ScanLock.__new__(ScanLock)
        probe.path = self.path
        probe.handle = open(str(self.path), 'r+')
        try:
            probe._lock_nonblocking()
        except ScanLockError:
            return True
        finally:
            probe.handle.close()
        return False

    def _lock_nonblocking(self):
        try:
            import fcntl
            try:
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ScanLockError(
                    'Another Service Screener process owns {}'.format(self.path)
                ) from error
        except ImportError:
            import msvcrt
            try:
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise ScanLockError(
                    'Another Service Screener process owns {}'.format(self.path)
                ) from error

    def release(self):
        if self.inherited or self.handle is None:
            return
        try:
            try:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            except ImportError:
                import msvcrt
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            self.handle.close()
            self.handle = None

    def child_environment(self):
        environment = os.environ.copy()
        environment[self.inherited_env] = '1'
        return environment

    def __enter__(self):
        return self.acquire()

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()
        return False
