import importlib.util
import pathlib
import sys
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest

# Name bound in every imported generated module; calling it (i.e. executing injected code) fails the test
INJECTED_MARKER = "INJECTED_MARKER"


@pytest.fixture
def import_generated(tmp_path: pathlib.Path) -> Iterator[Callable[[str], Any]]:
    """Write generated code to a file and import it as a module, failing if the marker is ever called/evaluated"""
    module_names: list[str] = []

    def _import(code: str) -> Any:  # noqa: ANN401
        module_name = f"_generated_client_{uuid.uuid4().hex}"
        path = tmp_path / f"{module_name}.py"
        path.write_text(code, encoding="utf-8")
        spec = importlib.util.spec_from_file_location(module_name, path)
        assert spec
        assert spec.loader
        module = importlib.util.module_from_spec(spec)

        def _injected(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("Injected code was executed")

        setattr(module, INJECTED_MARKER, _injected)
        sys.modules[module_name] = module
        module_names.append(module_name)
        spec.loader.exec_module(module)
        return module

    yield _import

    for name in module_names:
        sys.modules.pop(name, None)
