"""Regression tests ensuring values from untrusted ARC-32/ARC-56 app specs can't inject code into generated clients."""

import ast
import copy
import dataclasses
import json
import pathlib
from collections.abc import Callable
from typing import Any

import algokit_utils
import pytest

from algokit_client_generator.context import GeneratorContext
from algokit_client_generator.generator import generate
from algokit_client_generator.utils import (
    docstring_literal,
    is_safe_identifier,
    string_literal,
    to_safe_identifier,
)
from algokit_client_generator.writer import generate_client, render

# Any occurrence of this name as code (rather than inside a string/docstring) means attacker controlled text escaped
# out of a string literal, docstring or identifier and became code.
MARKER = "INJECTED_MARKER"

PAYLOADS = [
    f'"""; {MARKER}(); """',
    f'x"; {MARKER}(); "',
    f"x'; {MARKER}(); '",
    f'x\\"; {MARKER}(); #',
    "x\\",
    f'x\\"""\n{MARKER}()\n"""',
    f"x\n{MARKER}()\n",
    f"x: int\n{MARKER}()\ny",
    f"x\r\n{MARKER}()\r\n",
    f"x\r{MARKER}()\r",
    f"x\u2028{MARKER}()\u2029",
    f"x\x0c{MARKER}()\x0b",
    f'x"]; {MARKER}(); ["',
    f'x": int, **{{{MARKER}(): 1}}, "y',
    f"x = {MARKER}()",
    f"x\x00{MARKER}()",
    f"{MARKER}()",
    "class",
    "None",
    "__debug__",
    "1abc",
    "",
]

OPTION_VARIANTS = [
    {"preserve_names": False, "mode": "full"},
    {"preserve_names": True, "mode": "full"},
    {"preserve_names": False, "mode": "minimal"},
    {"preserve_names": True, "mode": "minimal"},
]


def _malicious_spec(p: str) -> dict[str, Any]:
    struct_name = f"S{p}"
    inner_struct_name = f"Inner{p}"
    struct_type = "(uint64,string,(string,(uint64)))"
    structs: dict[str, list[dict[str, Any]]] = {
        struct_name: [
            {"name": f"field{p}", "type": "uint64"},
            {"name": p or "empty", "type": "string"},  # Empty field names are rejected
            # Implicit nested struct, which also references another struct by name
            {
                "name": f"nested{p}",
                "type": [{"name": f"inner{p}", "type": "string"}, {"name": f"ref{p}", "type": inner_struct_name}],
            },
        ],
        inner_struct_name: [{"name": f"inner{p}", "type": "uint64"}],
        f"Other{p}": [{"name": f"ref{p}", "type": struct_name}],
    }
    return {
        "arcs": [],
        "name": f"App{p}",
        "desc": f"desc{p}",
        "structs": structs,
        "methods": [
            {
                "name": f"create{p}",
                "desc": f"method desc {p}",
                "args": [{"type": struct_type, "struct": struct_name, "name": f"arg{p}", "desc": f"d{p}"}],
                "returns": {"type": struct_type, "struct": struct_name, "desc": f"returns {p}"},
                "actions": {"create": ["NoOp"], "call": []},
            },
            {
                "name": f"call{p}",
                "args": [{"type": "uint64", "name": f"a{p}"}, {"type": "pay", "name": p}],
                "returns": {"type": "uint64"},
                "actions": {
                    "create": ["OptIn"],
                    "call": ["NoOp", "OptIn", "CloseOut", "UpdateApplication", "DeleteApplication"],
                },
            },
            # Overloaded method, so the full signature is used as the unique name
            {
                "name": f"call{p}",
                "args": [{"type": "string", "name": f"b{p}"}],
                "returns": {"type": "void"},
                "actions": {"create": [], "call": ["NoOp"]},
            },
            {
                "name": f"readonly{p}",
                "args": [{"type": "uint64"}],
                "returns": {"type": "uint64"},
                "readonly": True,
                "actions": {"create": [], "call": ["NoOp"]},
            },
        ],
        "state": {
            "schema": {"global": {"ints": 1, "bytes": 1}, "local": {"ints": 1, "bytes": 0}},
            "keys": {
                "global": {
                    f"g{p}": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "Zw==", "desc": f"d{p}"},
                    f"gb{p}": {"keyType": "AVMString", "valueType": "AVMBytes", "key": "Z2I="},
                },
                "local": {f"l{p}": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "bA=="}},
                "box": {f"b{p}": {"keyType": "AVMString", "valueType": struct_name, "key": "Yg=="}},
            },
            "maps": {
                "global": {},
                "local": {},
                "box": {
                    f"m{p}": {"keyType": "uint64", "valueType": "AVMBytes", "prefix": "bQ==", "desc": f"d{p}"},
                    f"ms{p}": {"keyType": struct_name, "valueType": struct_name, "prefix": "bXM="},
                },
            },
        },
        "bareActions": {"create": ["NoOp"], "call": ["NoOp", "UpdateApplication", "DeleteApplication"]},
    }


def _to_arc56(spec: dict[str, Any]) -> algokit_utils.Arc56Contract:
    return algokit_utils.Arc56Contract.from_json(json.dumps(spec))


def _generate_code(spec: dict[str, Any], *, preserve_names: bool = False, mode: str = "full") -> str:
    context = GeneratorContext(_to_arc56(spec), preserve_names=preserve_names, mode=mode)
    return render(generate(context))


def _code_references_to_marker(tree: ast.AST) -> list[str]:
    """Find any use of the marker as a name, attribute, definition or argument (i.e. as code, not as string data)"""
    found = []
    for node in ast.walk(tree):
        match node:
            case ast.Name(id=name) | ast.Attribute(attr=name) | ast.arg(arg=name) | ast.keyword(arg=name):
                pass
            case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
                pass
            case _:
                continue
        if name == MARKER:
            found.append(ast.dump(node))
    return found


@pytest.mark.parametrize("options", OPTION_VARIANTS, ids=lambda o: f"{o['mode']}-preserve_names={o['preserve_names']}")
@pytest.mark.parametrize("payload", PAYLOADS)
def test_generated_client_is_not_vulnerable_to_code_injection(
    payload: str, options: dict[str, Any], import_generated: Callable[[str], Any]
) -> None:
    code = _generate_code(_malicious_spec(payload), **options)

    # The generated code must be valid Python, with the payload only ever appearing in string data
    tree = ast.parse(code)
    assert _code_references_to_marker(tree) == []

    # Importing the generated client (which evaluates every class body) must not execute the payload
    import_generated(code)


def _set_app_name(spec: dict[str, Any], value: str) -> None:
    spec["name"] = value


def _set_struct_name(spec: dict[str, Any], value: str) -> None:
    spec["structs"][value] = spec["structs"].pop("Point")


def _set_arg_name(spec: dict[str, Any], value: str) -> None:
    spec["methods"][0]["args"][0]["name"] = value


def _set_struct_field_name(spec: dict[str, Any], value: str) -> None:
    spec["structs"]["Point"][0]["name"] = value


def _set_state_key_name(spec: dict[str, Any], value: str) -> None:
    spec["state"]["keys"]["global"][value] = spec["state"]["keys"]["global"].pop("counter")


def _simple_spec() -> dict[str, Any]:
    """A spec without any unusual names or structs, which generated a working client before names were made safe.

    This ensures that tests changing a single value of the spec fail without the protection against that value, rather
    than because the client can't be generated.
    """
    return {
        "arcs": [],
        "name": "Simple",
        "structs": {"Point": [{"name": "x", "type": "uint64"}]},
        "methods": [
            {
                "name": "call",
                "args": [{"type": "uint64", "name": "a"}],
                "returns": {"type": "uint64"},
                "actions": {"create": [], "call": ["NoOp"]},
            }
        ],
        "state": {
            "schema": {"global": {"ints": 1, "bytes": 0}, "local": {"ints": 0, "bytes": 0}},
            "keys": {
                "global": {"counter": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "Yw=="}},
                "local": {},
                "box": {},
            },
            "maps": {"global": {}, "local": {}, "box": {}},
        },
        "bareActions": {"create": ["NoOp"], "call": []},
    }


# Targeted payloads that produced valid Python which executed the payload when the generated client was imported
TARGETED_EXPLOITS = [
    pytest.param(_set_app_name, f'x"""; {MARKER}(); """', id="app name docstring"),
    pytest.param(_set_struct_name, f'x"""; {MARKER}(); """', id="struct name docstring"),
    pytest.param(_set_arg_name, f"x: int = {MARKER}(); y", id="method arg name"),
    pytest.param(_set_struct_field_name, f"x: int = {MARKER}(); y", id="struct field name"),
    pytest.param(_set_state_key_name, f"x: int = {MARKER}(); y", id="state key name"),
]


@pytest.mark.parametrize(("mutate", "payload"), TARGETED_EXPLOITS)
def test_targeted_exploits_are_not_executed_on_import(
    mutate: Callable[[dict[str, Any], str], None], payload: str, import_generated: Callable[[str], Any]
) -> None:
    spec = _simple_spec()
    mutate(spec, payload)
    code = _generate_code(spec)
    assert _code_references_to_marker(ast.parse(code)) == []
    import_generated(code)


def _malicious_arc32_spec(p: str) -> dict[str, Any]:
    def struct(name: str) -> dict[str, Any]:
        return {"name": f"{name}{p}", "elements": [[f"field{p}", "uint64"], [p or "empty", "string"]]}

    def schema(name: str) -> dict[str, Any]:
        return {"declared": {f"{name}{p}": {"type": "uint64", "key": f"k{p}", "descr": f"d{p}"}}, "reserved": {}}

    args = [{"type": "(uint64,string)", "name": f"arg{p}", "desc": f"d{p}"}]
    return {
        "hints": {
            f"call{p}((uint64,string))(uint64,string)": {
                "call_config": {"no_op": "CALL", "opt_in": "CALL"},
                "structs": {f"arg{p}": struct("Input"), "output": struct("Output")},
            }
        },
        "source": {"approval": "", "clear": ""},
        "state": {"global": {"num_byte_slices": 0, "num_uints": 1}, "local": {"num_byte_slices": 0, "num_uints": 1}},
        "schema": {"global": schema("g"), "local": schema("l")},
        "contract": {
            "name": f"App{p}",
            "desc": f"desc{p}",
            "methods": [
                {"name": f"call{p}", "args": args, "returns": {"type": "(uint64,string)"}, "desc": f"method desc {p}"}
            ],
            "networks": {},
        },
        "bare_call_config": {"no_op": "CREATE"},
    }


@pytest.mark.parametrize("options", OPTION_VARIANTS, ids=lambda o: f"{o['mode']}-preserve_names={o['preserve_names']}")
@pytest.mark.parametrize("payload", PAYLOADS)
def test_client_generated_from_arc32_file_is_not_vulnerable_to_code_injection(
    payload: str, options: dict[str, Any], tmp_path: pathlib.Path, import_generated: Callable[[str], Any]
) -> None:
    input_path, output_path = tmp_path / "application.json", tmp_path / "client.py"
    input_path.write_text(json.dumps(_malicious_arc32_spec(payload)), encoding="utf-8")
    generate_client(input_path, output_path, **options)
    code = output_path.read_text(encoding="utf-8")
    assert _code_references_to_marker(ast.parse(code)) == []
    module = import_generated(code)
    assert module.APP_SPEC.name == f"App{payload}"
    # Both structs and the method args
    assert sum(dataclasses.is_dataclass(v) and v.__module__ == module.__name__ for v in vars(module).values()) >= 3


def test_generated_client_preserves_untrusted_values_as_data(import_generated: Callable[[str], Any]) -> None:
    payload = f'"""\\\n{MARKER}() # \'"'
    spec = _malicious_spec(payload)
    code = _generate_code(spec)
    module = import_generated(code)

    app_name = f"App{payload}"
    client_class = next(v for k, v in vars(module).items() if k.startswith("App") and k.endswith("Client"))
    assert client_class.__doc__ == f"Client for interacting with {app_name} smart contract"
    assert module.APP_SPEC.name == app_name

    # TypedDicts with keys that aren't valid identifiers use the functional syntax, preserving the exact key names
    assert set(module.GlobalStateValue.__annotations__) == set(spec["state"]["keys"]["global"])
    assert set(module.BoxStateValue.__annotations__) == set(spec["state"]["keys"]["box"])

    # Method signatures are emitted as exact string literals
    arc56 = _to_arc56(spec)
    signatures = {m.to_abi_method().get_signature() for m in arc56.methods if m.args}
    args_signatures = {
        cls.abi_method_signature.fget(None)
        for name, cls in vars(module).items()
        if name.endswith("Args") and isinstance(cls, type) and hasattr(cls, "abi_method_signature")
    }
    assert args_signatures == signatures


def test_struct_return_values_are_resolved_via_static_mapping() -> None:
    payload = f'"; {MARKER}(); "'
    code = _generate_code(_malicious_spec(payload))
    assert "globals()" not in code
    assert f"{string_literal('S' + payload)}: SInjectedMarker" in code


def test_valid_identifiers_are_preserved() -> None:
    spec = _malicious_spec("x")
    spec["state"]["keys"]["global"] = {
        "someKey": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "Zw=="},
        "type": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "dA=="},
    }
    code = _generate_code(spec)
    assert "class GlobalStateValue(typing.TypedDict):" in code
    assert "    someKey: int\n" in code
    assert "    type: int\n" in code
    assert "    fieldx: int\n" in code
    assert "    argx: Sx\n" in code


@pytest.mark.parametrize(
    "actions",
    [
        {"create": ["NoOp"], "call": [f"NoOp]; {MARKER}(); #"]},
        {"create": [f"NoOp]; {MARKER}(); #"], "call": []},
        {"create": ["Bogus"], "call": []},
        {"create": [], "call": [42]},
    ],
)
def test_invalid_on_complete_actions_are_rejected(actions: dict[str, list[Any]]) -> None:
    bare_spec = _simple_spec()
    bare_spec["bareActions"] = actions
    with pytest.raises(ValueError, match="unknown OnComplete action"):
        _generate_code(bare_spec)

    method_spec = _simple_spec()
    method_spec["methods"][0]["actions"] = copy.deepcopy(actions)
    with pytest.raises(ValueError, match="unknown OnComplete action"):
        _generate_code(method_spec)


TRICKY_STRINGS = [
    'a"b',
    "a'b",
    "a\\b",
    "a\\",
    '"',
    '""',
    '"""',
    "\\'",
    'a\\"""b',
    "a\nb",
    "a\r\nb",
    "a\rb",
    "a\u2028b\u2029c",
    "a\x00b",
    "a\x0b\x0c\x1c\x85b",
    "\ud800",
    "unicode \u00e9\u4e2d\U0001f600",
    "",
]


@pytest.mark.parametrize("value", TRICKY_STRINGS)
def test_string_literal_round_trips(value: str) -> None:
    literal = string_literal(value)
    assert "\n" not in literal
    assert "\r" not in literal
    assert ast.literal_eval(literal) == value


@pytest.mark.parametrize("value", TRICKY_STRINGS)
def test_docstring_literal_round_trips(value: str) -> None:
    source = f"def f():\n    {docstring_literal(value)}\n"
    tree = ast.parse(source)
    func = tree.body[0]
    assert isinstance(func, ast.FunctionDef)
    assert len(func.body) == 1
    assert ast.get_docstring(func, clean=False) == value


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("valid_name", "valid_name"),
        ("camelCase", "camelCase"),
        ("type", "type"),
        ("class", "class_"),
        ("None", "None_"),
        ("__debug__", "__debug___"),
        ("1abc", "_1abc"),
        ("a b-c", "a_b_c"),
        (f"x\n{MARKER}()", f"x_{MARKER}_"),
        ("caf\u00e9", "caf\u00e9"),
        ("cafe\u0301", "caf\u00e9"),  # NFD -> NFKC
        ("\u212a", "K"),  # Kelvin sign -> NFKC "K"
        ("\ufb01", "fi"),  # ligature -> NFKC "fi"
        ("\uff43\uff4c\uff41\uff53\uff53", "class_"),  # fullwidth keyword -> NFKC + underscore
        ("\u0301abc", "_\u0301abc"),  # leading XID_Continue (not XID_Start)
        ("\u00b2", "_2"),  # superscript 2 -> NFKC "2" -> prefixed with underscore
        ("变量", "变量"),
        ("___", "___"),
    ],
)
def test_to_safe_identifier(value: str, expected: str) -> None:
    result = to_safe_identifier(value)
    assert result == expected
    assert is_safe_identifier(result)


@pytest.mark.parametrize("value", ["", "!!!", " ", "\U0001f600"])
def test_to_safe_identifier_rejects_names_without_usable_characters(value: str) -> None:
    with pytest.raises(ValueError, match="has no characters that can be used in an identifier"):
        to_safe_identifier(value)
