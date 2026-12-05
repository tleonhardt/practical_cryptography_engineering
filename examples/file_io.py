"""Read fixed-size inputs and create new output files exclusively."""

import os
from contextlib import ExitStack
from pathlib import Path


def read_exact(path: Path, size: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise ValueError(f"{path} must contain exactly {size} bytes")
    return data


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
