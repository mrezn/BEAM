#!/usr/bin/env python3
"""Launch llama-server with settings suitable for a text-only, low-RAM lab.

Ollama intentionally disables mmap for CPU inference and always forwards a
model's multimodal projector.  The evaluation only sends text, so retaining
the projector wastes roughly 1 GiB and can prevent the model from loading on
the 8 GiB lab host.  This shim is installed in place of ``llama-server`` while
the original executable is retained as ``llama-server.real``.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Sequence


def rewrite_arguments(arguments: Sequence[str]) -> list[str]:
    """Use mmap and suppress a forwarded multimodal projector.

    Device-discovery invocations do not contain either option and are passed
    through byte-for-byte.  This keeps the shim narrow and compatible with
    Ollama's normal runner discovery.
    """

    rewritten: list[str] = []
    projector_removed = False
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        if argument in {"--load-mode", "-lm"} and index + 1 < len(arguments):
            rewritten.extend((argument, "mmap"))
            index += 2
            continue
        if argument in {"--mmproj", "-mm", "--mmproj-url", "-mmu"} and index + 1 < len(arguments):
            projector_removed = True
            index += 2
            continue
        if argument in {"--mmproj-auto"}:
            projector_removed = True
            index += 1
            continue
        rewritten.append(argument)
        index += 1

    if projector_removed and "--no-mmproj" not in rewritten:
        rewritten.append("--no-mmproj")
    return rewritten


def main() -> None:
    runner = Path(
        os.environ.get("OLLAMA_REAL_LLAMA_SERVER")
        or Path(sys.argv[0]).with_name("llama-server.real")
    ).resolve()
    if not runner.is_file():
        raise SystemExit(f"original llama-server is missing: {runner}")
    os.execv(str(runner), [str(runner), *rewrite_arguments(sys.argv[1:])])


if __name__ == "__main__":
    main()
