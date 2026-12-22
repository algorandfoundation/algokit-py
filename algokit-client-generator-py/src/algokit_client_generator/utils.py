import keyword
import re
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


def is_safe_identifier(value: str) -> bool:
    """Return True if value is an ASCII Python identifier that is not a keyword or reserved name."""
    return isinstance(value, str) and value.isascii() and value.isidentifier() and not _is_reserved_name(value)


def to_safe_identifier(value: str) -> str:
    """Make a string safe to emit as a Python identifier in generated code.

    Valid identifiers are returned unchanged. Other characters are replaced with
    underscores, a leading digit is prefixed with an underscore, and keywords
    (and __debug__) get an underscore suffix.
    """
    if is_safe_identifier(value):
        return value

    safe_value = re.sub(r"[^A-Za-z0-9_]+", "_", str(value))
    if not safe_value:
        return "_"
    if safe_value[0].isdigit():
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


def sanitize_identifier(value: str, *, fallback: str = "identifier") -> str:
    """Return value unchanged if it is a safe identifier, otherwise return a safe identifier.

    This is used for identifiers that are user-facing names (such as dataclass fields)
    where preserving already-valid names is important for backwards compatibility.
    """
    if is_safe_identifier(value):
        return value

    candidate = to_safe_identifier(value)
    if candidate == "_":
        candidate = fallback
    if not is_safe_identifier(candidate):
        candidate = fallback
    if not is_safe_identifier(candidate):
        candidate = "identifier"
    return candidate


def escape_string_literal_content(value: str) -> str:
    """Escape arbitrary text so it can be embedded inside a double-quoted Python string literal."""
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
        return re.sub(r"[^a-zA-Z0-9_]+", "_", value)

    def escape_quotes(self, value: str) -> str:
        return escape_string_literal_content(value).replace("'", "\\'")

    def remove_enclosing_quotes(self, value: str) -> str:
        return re.sub(r'^"|"$', "", value)

    def is_safe_variable_identifier(self, value: str) -> bool:
        return is_safe_identifier(value)

    def _ensure_safe_identifier(self, value: str, fallback: str) -> str:
        return sanitize_identifier(value, fallback=fallback)


class DefaultSanitizer(BaseSanitizer):
    def make_safe_property_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return self._ensure_safe_identifier(safe_value, "property")

    def make_safe_type_identifier(self, value: str) -> str:
        safe_value = to_pascal_case(self.replace_invalid_with_underscore(value))
        return self._ensure_safe_identifier(safe_value, "Type")

    def make_safe_method_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return self._ensure_safe_identifier(safe_value, "method")

    def make_safe_variable_identifier(self, value: str) -> str:
        safe_value = to_snake_case(self.replace_invalid_with_underscore(value))
        return self._ensure_safe_identifier(safe_value, "value")

    def make_safe_string_type_literal(self, value: str) -> str:
        return self.escape_quotes(value)

    def get_safe_member_accessor(self, value: str) -> str:
        if self.is_safe_variable_identifier(value):
            return f".{value}"
        return f"[{string_literal(value)}]"


class PreservingSanitizer(BaseSanitizer):
    def make_safe_method_identifier(self, value: str) -> str:
        return sanitize_identifier(value, fallback="method")

    def make_safe_property_identifier(self, value: str) -> str:
        return sanitize_identifier(value, fallback="property")

    def make_safe_type_identifier(self, value: str) -> str:
        return sanitize_identifier(self.replace_invalid_with_underscore(value), fallback="Type")

    def make_safe_variable_identifier(self, value: str) -> str:
        return sanitize_identifier(self.replace_invalid_with_underscore(value), fallback="value")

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


def get_parts(value: str) -> list[str]:
    """Splits value into a list of words, with boundaries at _, and transitions between casing"""
    return re.findall("[A-Z][a-z]+|[0-9A-Z]+(?=[A-Z][a-z])|[0-9A-Z]{2,}|[a-z0-9]{2,}|[a-zA-Z0-9]", value)


def get_class_name(name: str, string_suffix: str = "") -> str:
    sanitizer = get_sanitizer(preserve_names=False)
    base_name = sanitizer.make_safe_type_identifier(name)
    if string_suffix:
        suffix = sanitizer.make_safe_type_identifier(string_suffix)
        return f"{base_name}{suffix}"
    return base_name


def get_class_name_prefix(name: str) -> str:
    """Like get_class_name, but may return an empty string (only valid when followed by a suffix)"""
    prefix = to_pascal_case(DefaultSanitizer().replace_invalid_with_underscore(name))
    # Keywords (e.g. None) are fine, as they're no longer a keyword once followed by a suffix
    return f"_{prefix}" if prefix[:1].isdigit() else prefix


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
    base_name = sanitize_identifier(base_name, fallback="symbol")
    suffix = 0
    while True:
        suffix_str = str(suffix) if suffix else ""
        symbol = f"{base_name}{suffix_str}"
        if is_safe_identifier(symbol) and symbol not in existing_symbols:
            existing_symbols.add(symbol)
            return symbol
        suffix += 1


SINGLE_QUOTE = '"'
TRIPLE_QUOTE = '"""'


def lines(block: str) -> DocumentParts:
    yield from block.splitlines()


def join(delimiter: str, items: Iterable[str]) -> DocumentParts:
    for idx, item in enumerate(m for m in items):
        if idx:
            yield delimiter
        yield item


def string_literal(value: str) -> str:
    return f'"{escape_string_literal_content(value)}"'


def escape_docstring_content(value: str) -> str:
    """Escape text so it cannot break out of a triple-quoted Python docstring."""
    # Escaping backslashes, quotes and non-printable characters (including newlines and line separators)
    # produces a valid single-line Python string literal body.
    return escape_string_literal_content(value)


def docstring_content(value: str) -> str:
    """Escape a value for safe embedding in a triple double-quoted docstring."""
    return escape_docstring_content(value)


def docstring_literal(value: str) -> str:
    return f'"""{escape_docstring_content(value)}"""'


def docstring(value: str) -> DocumentParts:
    yield Part.InlineMode
    yield TRIPLE_QUOTE
    value_lines = escape_docstring_content(value).splitlines()
    last_idx = len(value_lines) - 1
    for idx, line in enumerate(value_lines):
        yield line
        if idx != last_idx:
            yield Part.NewLine
    yield TRIPLE_QUOTE
    yield Part.RestoreLineMode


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
