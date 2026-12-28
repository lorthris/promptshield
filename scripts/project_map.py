"""Run this checkout's project map engine, or give its names to a script that imports this file.

project_files.py writes these bytes to scripts/project_map.py of each project. Edit launcher.py
in the engine directory.
"""

import hashlib
import importlib.util
import json
import os
import runpy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MAP_DIRECTORIES = ("docs/project_map", "project_map")
SOURCE_NAME = "project_map_source.json"
COPY_NAME = "engine"
DIGESTS_NAME = "digests.json"
ENGINE_NAME = "project_map.py"
OWN_TREE = "home/.claude/tools/project-map"
INSTALLED_TREE = ".claude/tools/project-map"

_engine = None
# What reading a damaged or hand-edited copy can raise.
_DAMAGE = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)
# Path.home() raises RuntimeError where it finds no home directory.
_NOT_INSTALLED = (OSError, RuntimeError)


class LauncherError(RuntimeError):
    """The checkout has no single map directory, or no engine that can be trusted."""


def map_directory(root):
    """Return the one map directory of ``root``, as a relative POSIX path."""
    found = [name for name in MAP_DIRECTORIES if (root / name / SOURCE_NAME).is_file()]
    if len(found) != 1:
        looked = found or MAP_DIRECTORIES
        problem = "two map directories" if found else "no map directory"
        raise LauncherError(
            f"{problem}: " + " and ".join(f"{name}/{SOURCE_NAME}" for name in looked)
        )
    return found[0]


def copy_files(folder):
    """Return the relative path of every file below ``folder``, without bytecode caches."""
    found = set()
    pending = [""]
    while pending:
        below = pending.pop()
        with os.scandir(folder / below) as entries:
            for entry in entries:
                name = below + entry.name
                if not entry.is_dir(follow_symlinks=False):
                    found.add(name)
                elif entry.name != "__pycache__":
                    pending.append(name + "/")
    return found


def _verify_copy(folder):
    """Refuse an engine copy that is not exactly the files and bytes that its list names."""
    try:
        listed = json.loads((folder / DIGESTS_NAME).read_bytes())["files"]
        for name, digest in sorted(listed.items()):
            if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"{name} differs from its digest")
        unlisted = sorted(copy_files(folder) - set(listed) - {DIGESTS_NAME})
        if unlisted:
            raise ValueError(f"unlisted files: {', '.join(unlisted)}")
    except _DAMAGE as exc:
        raise LauncherError(f"the engine copy in {folder} is damaged: {exc}") from exc
    return listed


def _installed_twin(listed):
    """Return the installed engine's folder if it holds the listed engine files, else None."""
    # A list without the engine would leave nothing to compare for the file that runs.
    if ENGINE_NAME not in listed:
        return None
    try:
        folder = Path.home() / INSTALLED_TREE
        same = all(
            hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest
            for name, digest in listed.items()
            if not name.startswith(".git")  # only a copy has Git's own files
        )
    except _NOT_INSTALLED:
        return None
    return folder if same else None


def find_engine(root, map_dir):
    """Return the engine's project_map.py.

    A named engine never falls back. A copy must verify; the installed engine then runs
    in its place if it holds the same files, because its bytecode is stored.
    """
    override = os.environ.get("PROJECT_MAP_ENGINE")
    copy = root / map_dir / COPY_NAME
    own = root / OWN_TREE / ENGINE_NAME
    if override:
        engine = Path(override).expanduser()
    elif os.path.lexists(copy):
        engine = (_installed_twin(_verify_copy(copy)) or copy) / ENGINE_NAME
    elif own.is_file():
        engine = own
    else:
        engine = Path.home() / INSTALLED_TREE / ENGINE_NAME
    try:
        with open(engine, "rb"):
            pass
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError) as exc:
        raise LauncherError(
            f"Project map engine is missing: {engine}. Install the shared project-map "
            "tool or set PROJECT_MAP_ENGINE to its project_map.py file."
        ) from exc
    except OSError as exc:
        problem = f"cannot read the project map engine {engine}: {exc}"
        raise LauncherError(problem) from exc
    engine = engine.resolve()
    helper = engine.with_name("project_map_index.py")
    if not helper.is_file():
        raise LauncherError(
            f"Project map index must be installed beside the trusted engine: {helper}"
        )
    return engine


def _locate():
    map_dir = map_directory(REPO_ROOT)
    engine = find_engine(REPO_ROOT, map_dir)
    # A checkout holds the engine as source, and its snapshot scan refuses __pycache__.
    sys.dont_write_bytecode = True
    return map_dir, engine


def _load(name, path):
    """Import one engine file by its path, so that no project file takes its place."""
    module = sys.modules.get(name)
    if module is not None and getattr(module, "__file__", None) == str(path):
        return module
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise LauncherError(f"cannot import the engine file: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def engine_module(name):
    """Return one module of this checkout's engine, without reading the map."""
    folder = _locate()[1].parent
    # Last, so that the importing script keeps its own `project_map`; this serves late imports.
    if str(folder) not in sys.path:
        sys.path.append(str(folder))
    return _load(name, folder / f"{name}.py")


def _core():
    """Load the engine itself, without configuring it."""
    engine_module("project_map_inventory")
    engine_module("project_map_index")
    return _load("project_map_core", _locate()[1])


def _configured_engine():
    global _engine
    if _engine is None:
        core = _core()
        core.configure(REPO_ROOT, map_directory(REPO_ROOT))
        _engine = core
    return _engine


def __getattr__(name):
    """Give importers the engine's names, reading nothing until one is asked for."""
    files = {"MAP_DIR": "", "SOURCE_PATH": SOURCE_NAME, "JSON_PATH": "project_map.json"}
    if name in files:
        return (REPO_ROOT / map_directory(REPO_ROOT)).resolve() / files[name]
    if name == "OUTPUT_PATHS":
        # The engine's own list, without configure(), which asks Git about every path.
        folder = (REPO_ROOT / map_directory(REPO_ROOT)).resolve()
        source = json.loads((folder / SOURCE_NAME).read_text(encoding="utf-8"))
        return _core().output_paths(REPO_ROOT, folder, source)
    if name in ("_load_json", "build_inventory"):
        return getattr(_configured_engine(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main():
    """Run the engine for this checkout with the arguments of this process."""
    try:
        map_dir, engine = _locate()
    except LauncherError as exc:
        sys.exit(f"project-map: {exc}")
    folder = engine.parent
    # A module that this process already holds under an engine name would replace the engine's.
    for name, module in list(sys.modules.items()):
        own = str(folder / f"{name}.py")
        held = getattr(module, "__file__", None)
        foreign = name not in ("project_map", "__main__") and held != own
        if foreign and os.path.isfile(own):
            del sys.modules[name]
    sys.path.insert(0, str(folder))
    # Arguments of the caller come later, so theirs win.
    sys.argv[1:1] = ["--root", str(REPO_ROOT), "--map-dir", map_dir]
    runpy.run_path(str(engine), run_name="__main__")


if __name__ == "__main__":
    main()
