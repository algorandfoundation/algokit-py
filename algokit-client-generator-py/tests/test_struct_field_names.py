# ruff: noqa: SLF001  # generated helpers and renamed (private looking) fields are accessed directly
"""Tests for struct fields (and structs) whose ARC-56 names aren't valid Python identifiers."""

import copy
import dataclasses
import json
from collections.abc import Callable
from typing import Any

import algokit_utils
import pytest
from algokit_utils.applications.abi import (
    get_abi_decoded_value,
    get_abi_encoded_value,
    get_abi_tuple_type_from_abi_struct_definition,
)
from algosdk.atomic_transaction_composer import ABIResult

from algokit_client_generator.context import GeneratorContext
from algokit_client_generator.generator import generate
from algokit_client_generator.utils import get_safe_field_names
from algokit_client_generator.writer import render

ROOT_TYPE = "(((string,string,uint64,uint64,bool),uint16))"

SPEC: dict[str, Any] = {
    "arcs": [],
    "name": "RenamedFields",
    "structs": {
        # A struct name that isn't PascalCase, referenced by name from an implicit nested struct
        "my vector": [
            {"name": "from", "type": "string"},
            {"name": "a b", "type": "string"},
            {"name": "a_b", "type": "uint64"},
            {"name": "__private", "type": "uint64"},
            {"name": "1st", "type": "bool"},
        ],
        "Root": [
            {
                "name": "nested struct",
                "type": [{"name": "class", "type": "my vector"}, {"name": "in", "type": "uint16"}],
            },
        ],
        "key": [{"name": "for", "type": "uint64"}],
    },
    "methods": [
        {
            "name": "echo",
            "args": [{"type": ROOT_TYPE, "struct": "Root", "name": "lambda"}],
            "returns": {"type": ROOT_TYPE, "struct": "Root"},
            "actions": {"create": [], "call": ["NoOp"]},
        }
    ],
    "state": {
        "schema": {"global": {"ints": 0, "bytes": 0}, "local": {"ints": 0, "bytes": 0}},
        "keys": {"global": {}, "local": {}, "box": {}},
        "maps": {
            "global": {},
            "local": {},
            "box": {"values": {"keyType": "key", "valueType": "Root", "prefix": "dg=="}},
        },
    },
    "bareActions": {"create": ["NoOp"], "call": []},
}

# The ABI value of a Root struct: (((from, a b, a_b, __private, 1st), in))
ROOT_TUPLE = [[["from value", "a b value", 3, 4, True], 5]]


def _generate_module(import_generated: Callable[[str], Any], *, preserve_names: bool) -> Any:  # noqa: ANN401
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(SPEC))
    code = render(generate(GeneratorContext(app_spec, preserve_names=preserve_names)))
    return import_generated(code)


def _root_type(module: Any) -> Any:  # noqa: ANN401
    return get_abi_tuple_type_from_abi_struct_definition(module.APP_SPEC.structs["Root"], module.APP_SPEC.structs)


def _assert_root(module: Any, root: Any) -> None:  # noqa: ANN401
    assert isinstance(root, module.Root)
    assert isinstance(root.nested_struct, module.RootNestedStruct)
    assert isinstance(root.nested_struct.class_, module.MyVector)
    vector = root.nested_struct.class_
    assert vector.from_ == "from value"
    assert vector.a_b1 == "a b value"
    assert vector.a_b == 3
    assert vector._MyVector__private == 4
    assert vector._1st is True
    assert root.nested_struct.in_ == 5


@pytest.fixture(params=[False, True], ids=["default", "preserve_names"])
def module(request: pytest.FixtureRequest, import_generated: Callable[[str], Any]) -> Any:  # noqa: ANN401
    return _generate_module(import_generated, preserve_names=request.param)


def test_renamed_fields_are_valid_identifiers_mapped_to_arc56_names(module: Any) -> None:  # noqa: ANN401
    fields = {f.name: f.metadata.get("arc56_name") for f in dataclasses.fields(module.MyVector)}
    assert fields == {
        "from_": "from",
        # "a_b" is already a valid identifier so keeps its name, and "a b" is made unique
        "a_b1": "a b",
        "a_b": None,
        # Private names are mangled by Python, so also map back to their ARC-56 name
        "_MyVector__private": "__private",
        "_1st": "1st",
    }
    assert {f.name: f.metadata.get("arc56_name") for f in dataclasses.fields(module.RootNestedStruct)} == {
        "class_": "class",
        "in_": "in",
    }
    assert {f.name: f.metadata.get("arc56_name") for f in dataclasses.fields(module.Root)} == {
        "nested_struct": "nested struct"
    }


def test_renamed_fields_are_populated_when_decoding(module: Any) -> None:  # noqa: ANN401
    encoded = _root_type(module).encode(ROOT_TUPLE)

    # Decoding state values
    decoded = get_abi_decoded_value(encoded, "Root", module.APP_SPEC.structs)
    _assert_root(module, module._init_dataclass(module.Root, decoded))

    # Decoding method return values
    algorand = algokit_utils.AlgorandClient.default_localnet()
    app_client = algokit_utils.AppClient(
        algokit_utils.AppClientParams(algorand=algorand, app_spec=module.APP_SPEC, app_id=1)
    )
    client = module.RenamedFieldsClient(app_client)
    method = module.APP_SPEC.get_arc56_method("echo").to_abi_method()
    abi_return = algokit_utils.ABIReturn(
        ABIResult(
            tx_id="",
            raw_value=encoded,
            return_value=_root_type(module).decode(encoded),
            decode_error=None,
            tx_info={},
            method=method,
        )
    )
    _assert_root(module, client.decode_return_value(method.get_signature(), abi_return))


def test_renamed_fields_round_trip_when_encoding(module: Any) -> None:  # noqa: ANN401
    encoded = _root_type(module).encode(ROOT_TUPLE)
    root = module._init_dataclass(module.Root, get_abi_decoded_value(encoded, "Root", module.APP_SPEC.structs))

    # Method args
    (args_value,) = module._parse_abi_args((root,))
    assert _root_type(module).encode(args_value) == encoded
    # The args dataclass is named EchoArgs, or echoArgs when preserving names
    args_class = next(value for name, value in vars(module).items() if name.lower() == "echoargs")
    (args_value,) = module._parse_abi_args(args_class(lambda_=root))
    assert _root_type(module).encode(args_value) == encoded

    # Struct map keys
    class Accessor:
        key: object = None

        def get_map(self, map_name: str) -> dict[Any, Any]:
            return {}

        def get_map_value(self, map_name: str, key: object) -> None:
            self.key = key

    accessor = Accessor()
    module._MapState(accessor, "values", module.Root).get_value(module.Key(for_=123))
    structs = module.APP_SPEC.structs
    assert get_abi_encoded_value(accessor.key, "key", structs) == get_abi_encoded_value({"for": 123}, "key", structs)


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        (["a", "b"], ["a", "b"]),
        (["a b", "a_b"], ["a_b1", "a_b"]),
        (["a_b", "a b", "a-b"], ["a_b", "a_b1", "a_b2"]),
        (["from", "from_"], ["from_1", "from_"]),
        (["\ufb01", "fi"], ["fi1", "fi"]),
        (["cafe\u0301", "caf\u00e9"], ["caf\u00e91", "caf\u00e9"]),
    ],
)
def test_get_safe_field_names(names: list[str], expected: list[str]) -> None:
    assert get_safe_field_names(names) == expected


@pytest.mark.parametrize("preserve_names", [False, True])
def test_unicode_identifiers_in_generated_client(
    import_generated: Callable[[str], Any],
    preserve_names: bool,  # noqa: FBT001
) -> None:
    spec = {
        "arcs": [],
        "name": "caféApp",
        "structs": {
            "caféStruct": [
                {"name": "caf\u00e9", "type": "uint64"},
                {"name": "cafe\u0301", "type": "string"},
                {"name": "变量", "type": "uint64"},
            ]
        },
        "methods": [
            {
                "name": "getCafé",
                "args": [{"name": "caféArg", "type": "(uint64,string,uint64)", "struct": "caféStruct"}],
                "returns": {"type": "(uint64,string,uint64)", "struct": "caféStruct"},
                "actions": {"create": [], "call": ["NoOp"]},
            }
        ],
        "state": {
            "schema": {"global": {"ints": 2, "bytes": 0}, "local": {"ints": 0, "bytes": 0}},
            "keys": {
                "global": {
                    "caf\u00e9": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "YQ=="},
                    "cafe\u0301": {"keyType": "AVMString", "valueType": "AVMUint64", "key": "Yg=="},
                },
                "local": {},
                "box": {},
            },
            "maps": {"global": {}, "local": {}, "box": {}},
        },
        "bareActions": {"create": ["NoOp"], "call": []},
    }
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(spec))
    module = import_generated(render(generate(GeneratorContext(app_spec, preserve_names=preserve_names))))
    assert hasattr(module, "CaféAppClient")
    # Non-NFKC state key falls back to functional TypedDict, preserving both exact keys
    assert set(module.GlobalStateValue.__annotations__) == {"caf\u00e9", "cafe\u0301"}
    # Struct fields: NFC "café" keeps its name, NFD "cafe\u0301" is disambiguated and mapped via metadata
    struct_cls = module.CaféStruct
    fields = {f.name: f.metadata.get("arc56_name") for f in dataclasses.fields(struct_cls)}
    assert fields == {"caf\u00e9": None, "caf\u00e91": "cafe\u0301", "变量": None}
    decoded = module._init_dataclass(struct_cls, {"caf\u00e9": 1, "cafe\u0301": "nfd", "变量": 2})
    assert decoded == struct_cls(café=1, café1="nfd", 变量=2)


def test_struct_class_name_collisions_are_resolved_deterministically() -> None:
    spec = copy.deepcopy(SPEC)
    # Both names convert to the class name "Z", so one gets a suffix, which mustn't depend on set iteration order
    spec["structs"]["z"] = [{"name": "a", "type": "uint64"}]
    spec["structs"]["Z"] = [{"name": "b", "type": "uint64"}]
    context = GeneratorContext(algokit_utils.Arc56Contract.from_json(json.dumps(spec)))
    assert context.structs["Z"].struct_class_name == "Z"
    assert context.structs["z"].struct_class_name == "Z1"


@pytest.mark.parametrize(
    "structs",
    [
        {"A": [{"name": "a", "type": "A"}]},
        {"A": [{"name": "b", "type": "B"}], "B": [{"name": "a", "type": "A"}]},
        {"A": [{"name": "nested", "type": [{"name": "a", "type": "A"}]}]},
    ],
)
def test_circular_struct_references_are_rejected(structs: dict[str, Any]) -> None:
    spec = copy.deepcopy(SPEC)
    spec["structs"].update(structs)
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(spec))
    with pytest.raises(ValueError, match="Circular struct reference involving A"):
        GeneratorContext(app_spec)


@pytest.mark.parametrize("name", ["", "!!!"])
def test_contract_name_without_identifier_characters_gives_unprefixed_classes(
    import_generated: Callable[[str], Any], name: str
) -> None:
    spec = copy.deepcopy(SPEC)
    spec["name"] = name
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(spec))
    module = import_generated(render(generate(GeneratorContext(app_spec))))
    assert hasattr(module, "Client")
    assert hasattr(module, "Factory")
