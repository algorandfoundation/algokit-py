import ast
import copy
import json
import pathlib
from typing import cast

import pytest
from algokit_utils import Arc56Contract

from algokit_client_generator import utils
from algokit_client_generator.context import GeneratorContext
from algokit_client_generator.generator import generate
from algokit_client_generator.writer import render

MARKER = "INJECTED_MARKER"

PAYLOADS = [
    f'""" ); {MARKER}(); #',
    f"x'); {MARKER}(); ('",
    f'x"); {MARKER}(); ("',
    f"x\\'); {MARKER}(); //",
    f'x\\"); {MARKER}(); //',
    f'x\n""";\n{MARKER}()\n#',
    f"x'] ; {MARKER}(); ['",
    f'x"] ; {MARKER}(); ["',
    f"x: int }}; {MARKER}(); class Q: pass #",
    "class",
    "1bad",
    "bad name",
]


def _base_spec() -> dict:
    path = (
        pathlib.Path(__file__).parent.parent
        / "examples"
        / "smart_contracts"
        / "artifacts"
        / "state"
        / "State.arc56.json"
    )
    return cast(dict, json.loads(path.read_text()))


def _malicious_spec(payload: str) -> dict:
    spec = copy.deepcopy(_base_spec())
    spec["name"] = f"App{payload}"
    spec["structs"][f"S{payload}"] = [
        {"name": f"field{payload}", "type": "uint64"},
        {"name": payload, "type": "string"},
    ]
    spec["methods"] = [
        {
            "name": f"call{payload}",
            "desc": f"desc {payload}",
            "args": [
                {"type": "uint64", "name": f"arg{payload}", "desc": payload},
                {"type": "uint64", "name": payload},
            ],
            "returns": {"type": "(uint64)", "struct": f"S{payload}"},
            "actions": {
                "call": ["NoOp", "OptIn", "CloseOut", "UpdateApplication", "DeleteApplication"],
                "create": ["NoOp"],
            },
            "events": [],
        },
        {
            "name": "readonly",
            "args": [{"type": "(uint64)", "struct": f"S{payload}", "name": "a"}],
            "returns": {"type": "(uint64)", "struct": f"S{payload}"},
            "readonly": True,
            "actions": {"call": ["NoOp"], "create": []},
            "events": [],
        },
    ]
    spec["bareActions"] = {
        "call": ["NoOp", "UpdateApplication", "DeleteApplication"],
        "create": ["NoOp", "OptIn"],
    }
    spec["state"] = {
        "schema": {"global": {"ints": 1, "bytes": 1}, "local": {"ints": 1, "bytes": 0}},
        "keys": {
            "global": {
                f"g{payload}": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "Zw=="},
                payload: {"keyType": "AVMString", "valueType": f"S{payload}", "key": "Z2I="},
            },
            "local": {
                f"l{payload}": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "bA=="},
            },
            "box": {
                f"b{payload}": {
                    "keyType": "AVMString",
                    "valueType": f"S{payload}",
                    "key": "Yg==",
                },
            },
        },
        "maps": {
            "global": {},
            "local": {},
            "box": {
                f"m{payload}": {
                    "keyType": "uint64",
                    "valueType": "AVMBytes",
                    "prefix": "bQ==",
                },
                payload: {
                    "keyType": "uint64",
                    "valueType": f"S{payload}",
                    "prefix": "cQ==",
                },
            },
        },
    }
    return spec


def _generate_code(spec: dict, *, preserve_names: bool, mode: str) -> str:
    arc56 = Arc56Contract.from_json(json.dumps(spec))
    context = GeneratorContext(arc56, preserve_names=preserve_names, mode=mode)
    return render(generate(context))


def _find_marker_identifiers(code: str) -> list[str]:
    tree = ast.parse(code)
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == MARKER:
            found.append(f"Name:{node.id}")
        elif isinstance(node, ast.Attribute) and node.attr == MARKER:
            found.append(f"Attribute:{node.attr}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == MARKER:
            found.append(f"Def:{node.name}")
    return found


@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("preserve_names", [False, True])
@pytest.mark.parametrize("mode", ["full", "minimal"])
def test_generated_client_is_not_vulnerable_to_code_injection(
    payload: str, *, preserve_names: bool, mode: str
) -> None:
    code = _generate_code(_malicious_spec(payload), preserve_names=preserve_names, mode=mode)
    assert _find_marker_identifiers(code) == []
    compile(code, "<generated>", "exec")


@pytest.mark.parametrize("action", [f"NoOp}}; {MARKER}(); {{", "Bogus", 42])
def test_rejects_invalid_on_complete_action(action: object) -> None:
    spec = _malicious_spec("x")
    spec["bareActions"]["create"] = [action]
    with pytest.raises(ValueError, match="unknown OnComplete action"):
        _generate_code(spec, preserve_names=False, mode="full")


def test_non_identifier_state_keys_use_functional_typeddict() -> None:
    payload = 'bad key" )'
    spec = _malicious_spec(payload)
    code = _generate_code(spec, preserve_names=False, mode="full")
    assert "GlobalStateValue = typing.TypedDict(" in code
    compile(code, "<generated>", "exec")


def test_decode_return_value_uses_static_struct_map() -> None:
    code = _generate_code(_malicious_spec("x"), preserve_names=False, mode="full")
    assert "_STRUCT_CLASSES: dict[str, typing.Type[typing.Any]]" in code
    assert "_STRUCT_CLASSES.get(arc56_method.returns.struct)" in code
    assert "globals().get(arc56_method.returns.struct)" not in code


def test_string_and_docstring_escaping_round_trips() -> None:
    values = [
        'a"b',
        "a'b",
        "a\\b",
        "a\\\nb",
        'a"""b',
        "a\nb",
        "a\r\nb",
        "a\u2028b\u2029c",
        "a\x00b",
        "",
    ]
    for value in values:
        code = f"x = {utils.string_literal(value)}"
        namespace: dict[str, object] = {}
        exec(compile(code, "<string>", "exec"), namespace)
        assert namespace["x"] == value

        doc_code = f"def f():\n    {utils.docstring_literal(value)}\n"
        namespace = {}
        exec(compile(doc_code, "<doc>", "exec"), namespace)
        assert namespace["f"].__doc__ == value

        namespace = {}
        rendered = render(utils.docstring(value))
        exec(compile(rendered, "<doc-render>", "exec"), namespace)
        assert namespace["__doc__"] == value
