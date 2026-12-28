# ruff: noqa: SLF001  # generated helpers and state classes are accessed directly
"""Tests for app spec names that collide with each other or with names used by the generated code."""

import dataclasses
import json
from collections.abc import Callable
from typing import Any

import algokit_utils
import pytest

from algokit_client_generator.context import GeneratorContext
from algokit_client_generator.generator import generate
from algokit_client_generator.writer import render

Import = Callable[[str], Any]

DEFAULT_VALUE = {"source": "literal", "data": "AAAAAAAAAAE=", "type": "uint64"}


def _fields(**fields: Any) -> list[dict[str, Any]]:
    return [{"name": name, "type": type_} for name, type_ in fields.items()]


def _method(
    name: str,
    *args: dict[str, Any],
    returns: str = "void",
    struct: str | None = None,
    call: tuple[str, ...] = ("NoOp",),
    create: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "name": name,
        "args": list(args),
        "returns": {"type": returns, **({"struct": struct} if struct else {})},
        "actions": {"create": list(create), "call": list(call)},
    }


def _key(value_type: str = "uint64") -> dict[str, str]:
    return {"keyType": "AVMString", "valueType": value_type, "key": "YQ=="}


def _generate(  # noqa: PLR0913
    *,
    name: str = "Hello",
    structs: dict[str, Any] | None = None,
    methods: list[dict[str, Any]] | None = None,
    global_keys: dict[str, Any] | None = None,
    global_maps: dict[str, Any] | None = None,
    box_keys: dict[str, Any] | None = None,
    bare_call: tuple[str, ...] = (),
    preserve_names: bool = False,
    mode: str = "full",
) -> str:
    spec = {
        "arcs": [],
        "name": name,
        "structs": structs or {},
        "methods": methods or [],
        "state": {
            "schema": {"global": {"ints": 0, "bytes": 0}, "local": {"ints": 0, "bytes": 0}},
            "keys": {"global": global_keys or {}, "local": {}, "box": box_keys or {}},
            "maps": {"global": global_maps or {}, "local": {}, "box": {}},
        },
        "bareActions": {"create": ["NoOp"], "call": list(bare_call)},
    }
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(spec))
    return render(generate(GeneratorContext(app_spec, preserve_names=preserve_names, mode=mode)))


def _struct_fields(cls: type) -> list[str]:
    assert (cls.__doc__ or "").startswith("Struct for ")
    return [field.name for field in dataclasses.fields(cls)]


@pytest.mark.parametrize("inline_field", ["x", "y"], ids=["same_shape", "different_shape"])
def test_declared_struct_name_takes_precedence_over_inline_struct(import_generated: Import, inline_field: str) -> None:
    structs = {"Order": _fields(item=_fields(**{inline_field: "uint64"})), "OrderItem": _fields(x="uint64")}
    module = import_generated(_generate(structs=structs))
    assert _struct_fields(module.OrderItem) == ["x"]
    assert _struct_fields(module.OrderItem1) == [inline_field]
    assert dataclasses.fields(module.Order)[0].type is module.OrderItem1


def test_struct_already_named_after_its_class_keeps_its_name(import_generated: Import) -> None:
    # "My Struct" sorts before "MyStruct", but only the latter is already a class name
    structs = {"My Struct": _fields(a="uint64"), "MyStruct": _fields(b="uint64")}
    module = import_generated(_generate(structs=structs))
    assert _struct_fields(module.MyStruct) == ["b"]
    assert _struct_fields(module.MyStruct1) == ["a"]


def test_inline_struct_can_have_the_name_of_the_contract(import_generated: Import) -> None:
    structs = {"Vault": _fields(config=_fields(x="uint64"))}
    module = import_generated(_generate(name="VaultConfig", structs=structs))
    assert _struct_fields(module.VaultConfig) == ["x"]
    assert dataclasses.fields(module.Vault)[0].type is module.VaultConfig
    assert hasattr(module, "VaultConfigClient")


def test_contract_name_does_not_collide_with_reserved_names(import_generated: Import) -> None:
    module = import_generated(_generate(name="Composer"))
    assert hasattr(module, "Composer1Client")


def test_unnamed_struct_arg_is_typed_as_the_struct(import_generated: Import) -> None:
    args = [{"name": "a", "type": "uint64"}, {"type": "(uint64)", "struct": "S"}]
    module = import_generated(_generate(structs={"S": _fields(x="uint64")}, methods=[_method("foo", *args)]))
    assert {f.name: f.type for f in dataclasses.fields(module.FooArgs)} == {"a": int, "arg1": module.S}


@pytest.mark.parametrize("name", ["None", "true"])
def test_keywords_followed_by_a_suffix_are_not_changed(import_generated: Import, name: str) -> None:
    code = _generate(name=name, methods=[_method(name.lower(), {"name": "a", "type": "uint64"})])
    module = import_generated(code)
    assert hasattr(module, f"{name.title()}Client")
    assert hasattr(module, f"{name.title()}Args")


@pytest.mark.parametrize(("preserve_names", "expected"), [(False, "FooBarArgs"), (True, "foo_barArgs")])
def test_args_class_name_casing(import_generated: Import, preserve_names: bool, expected: str) -> None:  # noqa: FBT001
    code = _generate(methods=[_method("foo_bar", {"name": "a", "type": "uint64"})], preserve_names=preserve_names)
    assert hasattr(import_generated(code), expected)


def test_dunder_field_names(import_generated: Import) -> None:
    names = ["__slots__", "__doc__", "__module__", "__class__", "__dict__", "__annotations__", "__slots_!", "x"]
    code = _generate(
        structs={"S": _fields(**dict.fromkeys(names, "uint64"))},
        methods=[_method("foo", *({"name": name, "type": "uint64"} for name in names))],
    )
    module = import_generated(code)
    expected = ["slots_", "doc_", "module_", "class_", "dict_", "annotations_", "slots_1", "x"]
    assert _struct_fields(module.S) == expected
    assert [field.name for field in dataclasses.fields(module.FooArgs)] == expected
    data = {name: idx for idx, name in enumerate(names)}
    assert dataclasses.astuple(module._init_dataclass(module.S, data)) == tuple(range(len(names)))


def test_renamed_struct_field_does_not_shadow_its_type(import_generated: Import) -> None:
    module = import_generated(_generate(structs={"1st": _fields(x="uint64"), "S": _fields(**{"1st": "1st"})}))
    (field,) = dataclasses.fields(module.S)
    assert (field.name, field.type) == ("_1st1", module._1st)


@pytest.mark.parametrize("preserve_names", [False, True])
@pytest.mark.parametrize(
    "spec",
    [
        {"structs": {"!": _fields(x="uint64")}},
        {"structs": {"S": _fields(**{"!": "uint64"})}},
        {"structs": {"S": _fields(**{"!": _fields(x="uint64")})}},
        {"methods": [_method("!")]},
        {"methods": [_method("foo", {"name": "!", "type": "uint64"})]},
        {"global_keys": {"!": _key()}},
    ],
    ids=["struct", "field", "inline_struct_field", "method", "arg", "state_key"],
)
def test_names_without_usable_characters_are_rejected(spec: dict[str, Any], preserve_names: bool) -> None:  # noqa: FBT001
    with pytest.raises(ValueError, match="name '!' has no characters that can be used in an identifier"):
        _generate(**spec, preserve_names=preserve_names)


def test_underscore_is_a_usable_name(import_generated: Import) -> None:
    module = import_generated(_generate(methods=[_method("_")], global_keys={"_": _key()}))
    assert "_" in vars(module.HelloSend)
    assert "_" in vars(module._GlobalState)
