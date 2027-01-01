#!/usr/bin/env python3

import subprocess
import sys
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parent.parent
UPDATE_FLAGS = ["--init", "--depth", "1"]


def main(argv: list[str]):
    names = argv[1:]
    if not names:
        names = ["kestrel-resin", "kestrel-core"]
    paths_to_check = [Path("subprojects") / name for name in names]

    try:
        releng = SOURCE_ROOT / "releng"
        if not (releng / "meson" / "meson.py").exists():
            print(f"Fetching releng...", flush=True)
            run(["git", "submodule", "update", *UPDATE_FLAGS, releng.name], cwd=SOURCE_ROOT)
            run(["git", "submodule", "update", *UPDATE_FLAGS], cwd=releng)

        for relpath in paths_to_check:
            subproject = SOURCE_ROOT / relpath
            if not (subproject / "meson.build").exists():
                print(f"Fetching {relpath.name}...", flush=True)
                run(["git", "submodule", "update", *UPDATE_FLAGS, relpath], cwd=SOURCE_ROOT)

            # kestrel-python/-node/-swift vendor the shared kestrel-bindgen generator
            # as a nested submodule that their meson build needs.
            gitmodules = subproject / ".gitmodules"
            bindgen = subproject / "kestrel-bindgen"
            if gitmodules.exists() and "kestrel-bindgen" in gitmodules.read_text() \
                    and not (bindgen / "kestrel_bindgen_core" / "__init__.py").exists():
                print(f"Fetching {relpath.name}'s kestrel-bindgen...", flush=True)
                run(["git", "submodule", "update", *UPDATE_FLAGS, "kestrel-bindgen"], cwd=subproject)
    except Exception as e:
        print(e, file=sys.stderr)
        if isinstance(e, subprocess.CalledProcessError):
            for label, data in [("Output", e.output), ("Stderr", e.stderr)]:
                if data:
                    print(f"{label}:\n\t| " + "\n\t| ".join(data.strip().split("\n")), file=sys.stderr)
        sys.exit(1)


def run(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, encoding="utf-8", check=True, **kwargs)


if __name__ == "__main__":
    main(sys.argv)
