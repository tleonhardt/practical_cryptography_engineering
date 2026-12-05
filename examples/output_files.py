"""Create new output files and roll back a pair if the second write fails."""

import os
from contextlib import ExitStack
from pathlib import Path


def write_outputs(*outputs: tuple[Path, bytes]) -> None:
    with ExitStack() as rollback:
        for path, data in outputs:
            # O_EXCL combines the existence check and creation into one operation.
            # Windows inherits the directory's ACL. POSIX applies owner-only mode.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(path, flags, 0o600)
            rollback.callback(path.unlink, missing_ok=True)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
        rollback.pop_all()
