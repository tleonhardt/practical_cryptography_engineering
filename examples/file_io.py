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
    paths = [path for path, _ in outputs]
    if len(set(paths)) != len(paths):
        raise ValueError("output paths must be distinct")
    for path in paths[1:]:
        if os.path.lexists(path):
            raise FileExistsError(f"output already exists: {path}")

    def owner_only(path, flags):
        return os.open(path, flags, 0o600)

    # Reserve every destination exclusively before writing any data. Close
    # descriptors on failure. A published pathname may now refer to another file.
    with ExitStack() as stack:
        streams = [stack.enter_context(open(path, "xb", opener=owner_only)) for path in paths]
        for stream, (_, data) in zip(streams, outputs, strict=True):
            stream.write(data)
