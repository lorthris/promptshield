"""Replace a file in one step, so that a failed write leaves the old one whole."""

import contextlib
import os
import stat
import uuid
from pathlib import Path
from typing import Optional, Union


def write_atomic(
    path: Union[str, Path], text: str, newline: Optional[str] = None, add_mode: int = 0
) -> None:
    """Write UTF-8 text through a temporary file in the target's folder.

    A link is followed and an existing file keeps its mode. A device or pipe is written directly.
    """
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        mode = None
    if mode is not None and not stat.S_ISREG(mode):
        with open(path, "w", encoding="utf-8", newline=newline) as f:
            f.write(text)
        return
    target = Path(os.path.realpath(path))
    temporary = target.parent / f".promptshield-{uuid.uuid4().hex}.tmp"
    try:
        with open(temporary, "x", encoding="utf-8", newline=newline) as f:
            # Set before the text goes in, so that a private file is never readable by others.
            if mode is not None or add_mode:
                kept = os.stat(temporary).st_mode if mode is None else mode
                os.chmod(temporary, stat.S_IMODE(kept) | add_mode)
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, target)
    except BaseException as e:
        # Windows will not remove a read-only file.
        with contextlib.suppress(OSError):
            os.chmod(temporary, stat.S_IREAD | stat.S_IWRITE)
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        if isinstance(e, OSError):
            # Name the file the caller asked for, not the temporary one.
            raise OSError(e.errno, e.strerror, str(path)) from e
        raise
