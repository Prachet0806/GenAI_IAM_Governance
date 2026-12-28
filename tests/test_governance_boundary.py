"""The unified governance read model must never become a dependency of enforcement.

Governance code may import domain code; domain code (enforcement, IAM workflow, collectors,
exports) may not import governance code. Only the API, which serves the read model, may.
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_DIRS = ("common", "lambdas", "reports")
GOVERNANCE = ROOT / "common" / "governance"


def _module(path: Path, root: Path = ROOT) -> str:
    return ".".join(path.relative_to(root).with_suffix("").parts)


def governance_imports(path: Path, root: Path = ROOT) -> list[str]:
    """Names of common.governance modules a file imports, resolving relative imports."""
    module = _module(path, root)
    package = module[: -len(".__init__")] if path.name == "__init__.py" else module.rsplit(".", 1)[0]
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), str(path))):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parent = package.split(".")[: len(package.split(".")) - node.level + 1]
                base = ".".join(parent + ([base] if base else []))
            names = [base] + [f"{base}.{alias.name}" for alias in node.names]
        else:
            continue
        found += [name for name in names if name == "common.governance" or name.startswith("common.governance.")]
    return found


def test_domain_code_never_imports_governance():
    files = [path for directory in DOMAIN_DIRS for path in (ROOT / directory).rglob("*.py")
             if GOVERNANCE not in path.parents]
    assert len(files) >= 40, "boundary scan found too few files; check DOMAIN_DIRS"
    offenders = {_module(path): names for path in files if (names := governance_imports(path))}
    assert offenders == {}, f"domain modules import the governance read model: {offenders}"


def test_scanner_detects_every_import_form(tmp_path):
    cases = {
        "common/a.py": "import common.governance.paths",
        "common/b.py": "from common.governance import paths",
        "common/c.py": "from common import governance",
        "common/agent_runtime/d.py": "from ..governance import paths",
        "common/agent_runtime/e.py": "from .. import governance",
        "common/f.py": "from common.governance_notes import x\nimport common.repo",
    }
    for name, source in cases.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(source, encoding="utf-8")
    detected = {name for name in cases if governance_imports(tmp_path / name, tmp_path)}
    assert detected == set(cases) - {"common/f.py"}


def test_gateway_and_iam_reviews_work_the_same_when_every_governance_function_raises(tmp_path):
    """Run their tests in a process where any call into common.governance fails.

    Audit exports are left out: they contain agent certifications, so they fail rather than omit them.
    """
    import os
    import subprocess
    import sys

    plugin = tmp_path / "broken_governance.py"
    plugin.write_text(
        "import importlib, inspect, pkgutil\n"
        "import common.governance as package\n"
        "def broken(*_, **__):\n    raise RuntimeError('governance is down')\n"
        "count = 0\n"
        "for info in pkgutil.iter_modules(package.__path__):\n"
        "    module = importlib.import_module('common.governance.' + info.name)\n"
        "    for name, value in list(vars(module).items()):\n"
        "        if inspect.isfunction(value) and value.__module__ == module.__name__:\n"
        "            setattr(module, name, broken)\n            count += 1\n"
        "assert count > 15\n", encoding="utf-8")
    env = {**os.environ, "ENABLE_UNIFIED_GOVERNANCE": "true", "PYTHONPATH": os.pathsep.join([str(tmp_path), str(ROOT)])}
    env.pop("POSTGRES_TEST_URL", None)  # the SQLite run is enough to show independence
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "broken_governance", "-p", "no:cacheprovider",
         "tests/test_agent_runtime.py", "tests/test_campaign_workflow.py",
         "-k", "not export"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-2000:]
