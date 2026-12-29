# ruff: noqa: SLF001  # generated helpers and renamed (private looking) fields are accessed directly
"""LocalNet round trip of a generated client whose struct (field) names aren't valid Python identifiers.

Uses the Structs example contract, with its app spec changed to give structs and struct fields names that need to be
renamed in the generated client. The ABI types are unchanged, so the contract behaves exactly the same.
"""

import importlib.util
import json
import pathlib
import sys
import uuid
from collections.abc import Iterator
from dataclasses import is_dataclass
from typing import Any

import algokit_utils
import pytest
from algokit_utils import AlgorandClient
from algokit_utils.models import AlgoAmount

from algokit_client_generator.context import GeneratorContext
from algokit_client_generator.generator import generate
from algokit_client_generator.writer import render

STRUCTS_SPEC_PATH = (
    pathlib.Path(__file__).parent.parent / "smart_contracts" / "artifacts" / "structs" / "Structs.arc56.json"
)


def _renamed_structs_spec() -> dict[str, Any]:
    spec = json.loads(STRUCTS_SPEC_PATH.read_text())
    structs = spec["structs"]
    assert structs["Vector"] == [{"name": "x", "type": "string"}, {"name": "y", "type": "string"}]
    assert structs["RootStruct"] == [{"name": "nested", "type": "NestedStruct"}]
    assert structs["NestedStruct"] == [{"name": "content", "type": "Vector"}]

    # A struct name that isn't PascalCase, with field names that are a keyword and contain a space
    structs["my vector"] = [{"name": "from", "type": "string"}, {"name": "a b", "type": "string"}]
    del structs["Vector"]
    # An implicit nested struct (whose field references "my vector" by name) in place of NestedStruct
    structs["RootStruct"] = [{"name": "nested struct", "type": [{"name": "class", "type": "my vector"}]}]
    del structs["NestedStruct"]
    # A private (name mangled) name, a name starting with a digit and a name with a space
    structs["Struct_WithNameVariations"] = [
        {"name": "__first", "type": "string"},
        {"name": "2nd", "type": "string"},
        {"name": "third variation", "type": "string"},
    ]
    # A struct with a single uint64 field has the same encoding as a uint64, so can be used as the box map key
    structs["key struct"] = [{"name": "for", "type": "uint64"}]
    spec["state"]["maps"]["box"]["my_boxmap_struct"]["keyType"] = "key struct"

    for location in ("keys", "maps"):
        for state in spec["state"][location].values():
            for info in state.values():
                if info["valueType"] == "Vector":
                    info["valueType"] = "my vector"
    assert "Vector" not in json.dumps({k: v for k, v in spec.items() if k not in ("source", "byteCode")})
    return spec


@pytest.fixture(params=[False, True], ids=["default", "preserve_names"])
def module(request: pytest.FixtureRequest, tmp_path: pathlib.Path) -> Iterator[Any]:
    app_spec = algokit_utils.Arc56Contract.from_json(json.dumps(_renamed_structs_spec()))
    code = render(generate(GeneratorContext(app_spec, preserve_names=request.param)))

    module_name = f"_renamed_structs_client_{uuid.uuid4().hex}"
    path = tmp_path / f"{module_name}.py"
    path.write_text(code, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec
    assert spec.loader
    generated = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = generated
    try:
        spec.loader.exec_module(generated)
        yield generated
    finally:
        sys.modules.pop(module_name, None)


def _assert_vector(module: Any, vector: Any) -> None:  # noqa: ANN401
    assert isinstance(vector, module.MyVector)
    assert vector.from_ == "1"
    assert vector.a_b == "2"


def _assert_root_struct(module: Any, root: Any) -> None:  # noqa: ANN401
    assert isinstance(root, module.RootStruct)
    assert isinstance(root.nested_struct, module.RootStructNestedStruct)
    _assert_vector(module, root.nested_struct.class_)


def test_renamed_struct_fields_round_trip(module: Any, algorand: AlgorandClient) -> None:  # noqa: ANN401
    deployer = algorand.account.random()
    algorand.account.ensure_funded_from_environment(deployer, AlgoAmount.from_algo(100))
    factory = algorand.client.get_typed_app_factory(module.StructsFactory, default_sender=deployer.address)
    client, _ = factory.deploy()

    # Method return values
    _assert_root_struct(module, client.send.give_me_root_struct().abi_return)
    name_variations = client.send.give_me_struct_with_name_variations().abi_return
    assert isinstance(name_variations, module.StructWithNameVariations)
    assert name_variations._StructWithNameVariations__first == "1"
    assert name_variations._2nd == "2"
    assert name_variations.third_variation == "3"

    # Method return values decoded via decode_return_value (with a note, so it isn't a duplicate transaction)
    result = client.new_group().give_me_root_struct(params=algokit_utils.CommonAppCallParams(note=b"group")).send()
    _assert_root_struct(
        module, client.decode_return_value("give_me_root_struct()(((string,string)))", result.returns[0])
    )

    # Global state
    global_state = client.state.global_state.get_all()
    _assert_vector(module, global_state["my_struct"])
    _assert_vector(module, client.state.global_state.my_struct)
    _assert_root_struct(module, global_state["my_nested_struct"])
    _assert_root_struct(module, client.state.global_state.my_nested_struct)

    algorand.account.ensure_funded_from_environment(client.app_address, AlgoAmount.from_algo(10))
    client.send.opt_in.opt_in()

    # Local state
    local_state = client.state.local_state(deployer.address)
    _assert_vector(module, local_state.my_localstate_struct)
    _assert_root_struct(module, local_state.get_all()["my_nested_localstate_struct"])

    # Boxes, including a box map with a struct key (which is encoded from the dataclass)
    _assert_vector(module, client.state.box.my_box_struct)
    _assert_root_struct(module, client.state.box.my_nested_box_struct)
    box_map_value = client.state.box.my_boxmap_struct.get_value(module.KeyStruct(for_=123))
    _assert_vector(module, box_map_value)
    assert is_dataclass(box_map_value)
    _assert_root_struct(module, client.state.box.my_nested_boxmap_struct.get_value(123))
