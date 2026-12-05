"""Publish complete output files with owner-only permissions and no overwrites."""

import os
from contextlib import ExitStack
from pathlib import Path
from tempfile import NamedTemporaryFile


def write_outputs(*outputs: tuple[Path, bytes]) -> None:
    """Stage every file before publishing. Undo earlier links if a later one fails."""
    staged = []
    with ExitStack() as cleanup:
        for path, data in outputs:
            with NamedTemporaryFile(dir=path.parent, prefix=".pce-", delete=False) as temp:
                temporary_path = Path(temp.name)
                cleanup.callback(temporary_path.unlink, missing_ok=True)
                temp.write(data)
            staged.append((temporary_path, path))

        published = []
        try:
            for temporary_path, path in staged:
                # link() publishes the finished inode and fails if path already exists.
                os.link(temporary_path, path)
                published.append((temporary_path, path))
        except BaseException:
            for temporary_path, path in published:
                try:
                    if temporary_path.samefile(path):
                        path.unlink()
                except FileNotFoundError:
                    pass
            raise
