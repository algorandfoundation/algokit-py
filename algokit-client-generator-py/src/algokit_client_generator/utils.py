import keyword
import re
import unicodedata
from collections.abc import Collection, Iterable
from enum import Enum
from typing import TYPE_CHECKING, Protocol

from algosdk import abi

from algokit_client_generator.document import DocumentParts, Part

if TYPE_CHECKING:
    from algokit_client_generator.spec import ABIStruct


NEW_LINE = "\n"

# Dataclass field metadata key recording a struct field's ARC-56 name, when it differs from the Python field name.
# Must match the key read by the generated _init_dataclass helper (see generators/helpers.py)
STRUCT_FIELD_NAME_METADATA_KEY = "arc56_name"


class Sanitizer(Protocol):
    def make_safe_type_identifier(self, value: str) -> str:
        """Convert string to a safe type identifier (PascalCase)"""
        ...

    def make_safe_method_identifier(self, value: str) -> str:
        """Convert string to a safe method identifier (snake_case)"""
        ...

    def make_safe_variable_identifier(self, value: str) -> str:
        """Convert string to a safe variable identifier (snake_case)"""
        ...

    def make_safe_property_identifier(self, value: str) -> str:
        """Convert string to a safe property identifier (snake_case)"""
        ...

    def make_safe_string_type_literal(self, value: str) -> str:
        """Convert string to a safe string literal by escaping quotes"""
        ...

    def get_safe_member_accessor(self, value: str) -> str:
        """Get safe member accessor syntax"""
        ...

    def is_safe_variable_identifier(self, value: str) -> bool:
        """Check if string is a safe variable identifier"""
        ...


def _is_reserved_name(value: str) -> bool:
    """Check if a name is a keyword or __debug__ (which cannot be assigned to or annotated)."""
    return keyword.iskeyword(value) or value == "__debug__"


def _is_xid_continue(char: str) -> bool:
    """Check if a single character is XID_Continue (compatible with Python <3.15)."""
    return f"_{char}".isidentifier()


def is_safe_identifier(value: str) -> bool:
    """Return True if value is an NFKC-normalized Python identifier that is not a keyword or reserved name."""
    return (
        isinstance(value, str)
        and value.isidentifier()
        and unicodedata.normalize("NFKC", value) == value
        and not _is_reserved_name(value)
    )


def _replace_invalid_characters(value: str, *, allow_empty: bool = False) -> str:
    """NFKC-normalize value and replace each run of non-XID_Continue characters with an underscore."""
    normalized = unicodedata.normalize("NFKC", value)
    parts: list[str] = []
    has_usable = False
    in_invalid = False
    for char in normalized:
        if _is_xid_continue(char):
            has_usable = True
            in_invalid = False
            parts.append(char)
        elif not in_invalid:
            in_invalid = True
            parts.append("_")
    if not has_usable:
        if allow_empty:
            return ""
        raise ValueError(f"Invalid app spec: name {value!r} has no characters that can be used in an identifier")
    return "".join(parts)


def to_safe_identifier(value: str) -> str:
    """Make a string safe to emit as a Python identifier in generated code.

    Valid NFKC-normalized identifiers are returned unchanged. Otherwise, the
    string is NFKC-normalized, non-XID_Continue characters are replaced with
    underscores, a leading non-XID_Start character is prefixed with an
    underscore, and keywords (and __debug__) get an underscore suffix. Names
    without any usable characters are rejected.
    """
    if is_safe_identifier(value):
        return value

    safe_value = _replace_invalid_characters(str(value))
    if not safe_value[0].isidentifier():
        safe_value = f"_{safe_value}"
    if _is_reserved_name(safe_value):
        safe_value = f"{safe_value}_"
    return safe_value


def _is_dunder_name(value: str) -> bool:
    return value.startswith("__") and value.endswith("__") and bool(value.strip("_"))


def get_safe_field_names(names: list[str], *, avoid: Collection[str] = ()) -> list[str]:
    """Convert names to unique, safe Python identifiers for use as (dataclass) field names.

    Names that are already safe identifiers are kept as is (and take precedence), other names are converted with
    to_safe_identifier and made unique by adding a numeric suffix if needed. Names with a special meaning in a class
    body (e.g. __slots__) are also changed.

    Names in avoid are not given to changed names, but don't cause a name that is already safe to be changed.
    """

    def can_keep(name: str) -> bool:
        return is_safe_identifier(name) and not _is_dunder_name(name)

    used = {name for name in names if can_keep(name)} | set(avoid)
    result = []
    for name in names:
        if can_keep(name):
            result.append(name)
            continue
        base_name = to_safe_identifier(name)
        if _is_dunder_name(base_name):
            base_name = to_safe_identifier(f"{base_name.strip('_')}_")
        safe_name, suffix = base_name, 0
        while safe_name in used:
            suffix += 1
            safe_name = f"{base_name}{suffix}"
        used.add(safe_name)
        result.append(safe_name)
    return result


def escape_string_literal_content(value: str) -> str:
    """Escape arbitrary text so it can be embedded inside a (single or triple) double-quoted Python string literal.

    The result is always a single line. This includes docstrings, as they only contain names and signatures from the
    app spec, and utils.indented would change the whitespace of any additional lines.
    """
    escaped = []
    for char in str(value):
        if char in ('"', "\\"):
            escaped.append(f"\\{char}")
        elif char.isprintable():
            escaped.append(char)
        else:
            escaped.append(char.encode("unicode_escape").decode("ascii"))
    return "".join(escaped)


class BaseSanitizer:
    def replace_invalid_with_underscore(self, value: str) -> str:
        return _replace_invalid_characters(value)

    def escape_quotes(self, value: str) -> str:
        return escape_string_literal_content(value).replace("'", "\\'")

    def remove_enclosing_quotes(self, value: str) -> str:
        return re.sub(r'^"|"$', "", value)

    def is_safe_variable_identifier(self, value: str) -> bool:
        return is_safe_identifier(value)


class DefaultSanitizer(BaseSanitizer):
    def make_safe_property_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return to_safe_identifier(safe_value or "_")

    def make_safe_type_identifier(self, value: str) -> str:
        safe_value = to_pascal_case(self.replace_invalid_with_underscore(value))
        return to_safe_identifier(safe_value or "_")

    def make_safe_method_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return to_safe_identifier(safe_value or "_")

    def make_safe_variable_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return to_safe_identifier(safe_value or "_")

    def make_safe_string_type_literal(self, value: str) -> str:
        return self.escape_quotes(value)

    def get_safe_member_accessor(self, value: str) -> str:
        if self.is_safe_variable_identifier(value):
            return f".{value}"
        return f"[{string_literal(value)}]"


class PreservingSanitizer(BaseSanitizer):
    def make_safe_method_identifier(self, value: str) -> str:
        return to_safe_identifier(value)

    def make_safe_property_identifier(self, value: str) -> str:
        return to_safe_identifier(value)

    def make_safe_type_identifier(self, value: str) -> str:
        return to_safe_identifier(self.replace_invalid_with_underscore(value))

    def make_safe_variable_identifier(self, value: str) -> str:
        return to_safe_identifier(self.replace_invalid_with_underscore(value))

    def make_safe_string_type_literal(self, value: str) -> str:
        return self.escape_quotes(value)

    def get_safe_member_accessor(self, value: str) -> str:
        if self.is_safe_variable_identifier(value):
            return f".{value}"
        return f"[{string_literal(value)}]"


def get_sanitizer(*, preserve_names: bool = False) -> Sanitizer:
    """Get appropriate sanitizer based on configuration"""
    return PreservingSanitizer() if preserve_names else DefaultSanitizer()


# Helper functions
def to_pascal_case(value: str) -> str:
    """Convert string to PascalCase, handling both snake_case and existing PascalCase inputs"""
    # First split on underscores
    words = value.split("_")
    split_words = []
    for word in words:
        if word:
            parts = get_parts(word)
            split_words.extend(parts)
    return "".join(word.capitalize() for word in split_words)


def to_snake_case(text: str) -> str:
    """Convert string to snake_case"""
    return "_".join([c.lower() for c in get_parts(text)]).lstrip("_")


class IOType(Enum):
    INPUT = "input"
    OUTPUT = "output"


_PARTS_PATTERN = re.compile(r"UL+|[DU]+(?=UL)|[DU]{2,}|[LD]{2,}|O+|[ULD]")


def get_parts(value: str) -> list[str]:
    """Splits value into a list of words, with boundaries at _, and transitions between casing"""
    classes: list[str] = []
    for char in value:
        if char == "_" or not _is_xid_continue(char):
            classes.append("_")
        elif char.isupper() or char.istitle():
            classes.append("U")
        elif char.islower():
            classes.append("L")
        elif char.isdigit():
            classes.append("D")
        elif classes and classes[-1] in ("U", "L", "O") and unicodedata.category(char).startswith("M"):
            classes.append(classes[-1])
        else:
            classes.append("O")
    return [value[m.start() : m.end()] for m in _PARTS_PATTERN.finditer("".join(classes))]


def get_class_name(name: str, string_suffix: str = "") -> str:
    sanitizer = get_sanitizer(preserve_names=False)
    base_name = sanitizer.make_safe_type_identifier(name)
    if string_suffix:
        suffix = sanitizer.make_safe_type_identifier(string_suffix)
        return f"{base_name}{suffix}"
    return base_name


def get_class_name_prefix(name: str) -> str:
    """Like get_class_name, but may return an empty string (only valid when followed by a suffix)"""
    prefix = unicodedata.normalize("NFKC", to_pascal_case(_replace_invalid_characters(name, allow_empty=True)))
    # Keywords (e.g. None) are fine, as they're no longer a keyword once followed by a suffix
    return f"_{prefix}" if prefix and not prefix[0].isidentifier() else prefix


def get_args_class_name(client_method_name: str, sanitizer: Sanitizer) -> str:
    """Get the name of the dataclass for a method's arguments"""
    prefix = sanitizer.make_safe_type_identifier(client_method_name)
    # The underscore added to keywords isn't needed when followed by a suffix
    if prefix.endswith("_") and _is_reserved_name(prefix[:-1]):
        prefix = prefix[:-1]
    return f"{prefix}Args"


def get_method_name(name: str, string_suffix: str = "") -> str:
    sanitizer = get_sanitizer(preserve_names=False)
    base_name = sanitizer.make_safe_method_identifier(name)
    if string_suffix:
        suffix = sanitizer.make_safe_method_identifier(string_suffix)
        return f"{base_name}_{suffix}"
    return base_name


def get_struct_name(struct_name: str) -> str:
    if not struct_name.startswith("{"):
        return struct_name
    sanitizer = get_sanitizer(preserve_names=False)
    cleaned = struct_name.replace("{", "").replace("}", "").strip()
    return sanitizer.make_safe_type_identifier(cleaned)


def abi_type_to_python(abi_type: abi.ABIType, io_type: IOType = IOType.OUTPUT) -> str:  # noqa: PLR0911, C901, PLR0912  # type: ignore[PLR0911]
    match abi_type:
        case abi.UintType():
            return "int"
        case abi.ArrayDynamicType() as array:
            child = array.child_type
            if isinstance(child, abi.ByteType):
                return "bytes | str" if io_type == IOType.INPUT else "bytes"
            return f"list[{abi_type_to_python(child, io_type)}]"
        case abi.ArrayStaticType() as array:
            child = array.child_type
            if isinstance(child, abi.ByteType):
                if io_type == IOType.INPUT:
                    return f"bytes | str | tuple[{', '.join('int' for _ in range(array.static_length))}]"
                return "bytes"
            inner_type = abi_type_to_python(child, io_type)
            return f"tuple[{', '.join(inner_type for _ in range(array.static_length))}]"
        case abi.AddressType():
            return "str"
        case abi.BoolType():
            return "bool"
        case abi.UfixedType():
            return "decimal.Decimal"
        case abi.TupleType() as tuple_type:
            return f"tuple[{', '.join(abi_type_to_python(t, io_type) for t in tuple_type.child_types)}]"
        case abi.ByteType():
            return "int"
        case abi.StringType():
            return "str"
        case _:
            return "typing.Any"


def map_abi_type_to_python(  # noqa: C901, PLR0911
    abi_type_str: str, io_type: IOType = IOType.OUTPUT, structs: dict[str, "ABIStruct"] | None = None
) -> str:
    match abi_type_str:
        case _ if structs and abi_type_str in structs:
            return structs[abi_type_str].struct_class_name
        case "void":
            return "None"
        case "AVMBytes":
            return "bytes"
        case "AVMUint64":
            return "int"
        case "AVMString":
            return "str"
        case "tuple":
            return "tuple"
        case abi.ABIReferenceType.ASSET | abi.ABIReferenceType.APPLICATION:
            return "int"
        case abi.ABIReferenceType.ACCOUNT:
            return "str | bytes"
        case _ if abi.is_abi_transaction_type(abi_type_str):
            return "algokit_utils.AppMethodCallTransactionArgument"
        case _:
            try:
                abi_type = abi.ABIType.from_string(abi_type_str)
                return abi_type_to_python(abi_type, io_type)
            except Exception as e:
                raise ValueError(f"Unknown ABI type: {abi_type_str}") from e


def get_unique_symbol_by_incrementing(
    existing_symbols: set[str], base_name: str, sanitizer: Sanitizer | None = None
) -> str:
    """Get a unique symbol by incrementing a number suffix if needed"""
    if sanitizer is None:
        sanitizer = get_sanitizer(preserve_names=False)
    base_name = to_safe_identifier(base_name)
    suffix = 0
    while True:
        suffix_str = str(suffix) if suffix else ""
        symbol = f"{base_name}{suffix_str}"
        if is_safe_identifier(symbol) and symbol not in existing_symbols:
            existing_symbols.add(symbol)
            return symbol
        suffix += 1


SINGLE_QUOTE = '"'


def lines(block: str) -> DocumentParts:
    yield from block.splitlines()


def join(delimiter: str, items: Iterable[str]) -> DocumentParts:
    for idx, item in enumerate(m for m in items):
        if idx:
            yield delimiter
        yield item


def string_literal(value: str) -> str:
    return f'"{escape_string_literal_content(value)}"'


def docstring_literal(value: str) -> str:
    return f'"""{escape_string_literal_content(value)}"""'


def docstring(value: str) -> DocumentParts:
    yield docstring_literal(value)


def indented(code_block: str, indent_size: int = 4) -> DocumentParts:
    code_block = code_block.strip()
    current_indents = 0
    source_indent_size = indent_size
    for line in code_block.splitlines():
        indents = (len(line) - len(line.lstrip(" "))) / source_indent_size
        while indents > current_indents:
            yield Part.IncIndent
            current_indents += 1
        while indents < current_indents:
            yield Part.DecIndent
            current_indents -= 1
        yield line.strip()
    while current_indents > 0:
        yield Part.DecIndent
        current_indents -= 1
