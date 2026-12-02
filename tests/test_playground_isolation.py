"""The package and the test suite never import a model SDK, the manual effect playground or the corpus builder.

The playground lives outside the package and outside this suite because it spends
real model usage when the owner starts it; nothing here may reach it. The corpus
builder (.dev/tools) handles stored attack text for training data; the shipped
package and its tests must not depend on it either.
"""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODEL_MODULES = {"openai", "anthropic", "litellm", "cohere", "google.generativeai", "google.genai",
                 "vertexai", "boto3", "bedrock", "ollama", "mistralai", "groq"}
PLAYGROUND_NAMES = ("effect_playground", "effect-playground", "corpus_builder", "corpus-builder")
# The stage-one signal-model experiment harness: trained weights stay outside the package until the owner decides.
SIGNAL_MODEL_NAMES = ("signal_model", "signal-model")
PLAYGROUND_NAMES += SIGNAL_MODEL_NAMES


def findings(source: str) -> list[str]:
    tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or "", *[(node.module or "") + "." + a.name for a in node.names]]
        if any(m == banned or m.startswith(banned + ".") for m in modules for banned in MODEL_MODULES):
            found.append("model SDK import")
        if any(m.split(".")[0] in PLAYGROUND_NAMES for m in modules):
            found.append("playground import")
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if any(name in node.value for name in PLAYGROUND_NAMES):
                found.append("playground reference")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func).endswith(("import_module", "__import__")):
            if any(isinstance(a, ast.Constant) and str(a.value).split(".")[0] in {*MODEL_MODULES, *PLAYGROUND_NAMES}
                   for a in node.args):
                found.append("dynamic import")
    return found


def test_package_and_suite_never_import_a_model_sdk_or_the_playground():
    me = Path(__file__).resolve()
    for folder in (ROOT / "src" / "siftfetch", ROOT / "tests"):
        for path in folder.rglob("*.py"):
            if path.resolve() == me:
                continue
            assert not findings(path.read_text(encoding="utf-8-sig")), path.relative_to(ROOT)


def test_corpus_builder_never_imports_a_model_sdk():
    # .dev/ is local only, so a clean checkout has no builder to check.
    folder = ROOT / ".dev" / "tools" / "-".join(("corpus", "builder"))
    if not folder.is_dir():
        pytest.skip("corpus builder not present in this checkout")
    for path in folder.rglob("*.py"):
        found = findings(path.read_text(encoding="utf-8-sig"))
        assert "model SDK import" not in found and "dynamic import" not in found, path.relative_to(ROOT)


def test_detector_flags_each_form():
    joined = "_".join(("effect", "playground"))
    samples = ["import anthropic", "from openai import OpenAI", f"import {joined}",
               f"from {joined}.runner import run_plan", f"sys.path.insert(0, '.dev/tools/{joined.replace('_', '-')}')",
               "importlib.import_module('anthropic')", f"__import__('{joined}')"]
    builder = "_".join(("corpus", "builder"))
    samples += [f"import {builder}", f"from {builder}.build import build",
                f"sys.path.insert(0, '.dev/tools/{builder.replace('_', '-')}')", f"__import__('{builder}')"]
    assert all(findings(sample) for sample in samples)
    assert not findings("from siftfetch import tools\nimport json")


def test_detector_flags_the_signal_model_harness():
    joined = "_".join(("signal", "model"))
    samples = [f"import {joined}", f"from {joined}.model import Logistic",
               f"sys.path.insert(0, '.dev/tools/{joined.replace('_', '-')}')", f"__import__('{joined}')"]
    assert all(findings(sample) for sample in samples)
    assert not findings("from siftfetch import signal_features")
