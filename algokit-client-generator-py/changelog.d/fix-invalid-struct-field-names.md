## Fixes

- Support ARC-56 struct and struct field names that are not valid Python identifiers by renaming them to safe unique identifiers and mapping fields back to their ARC-56 names when decoding/encoding
- Generate struct classes in a deterministic order, handle implicit nested struct references, and reject circular struct references with a clear error
- Struct, field and argument names containing non-ASCII characters are now also renamed to ASCII identifiers (e.g. `größe` becomes `gr_e`), which changes the generated names for app specs that use them
- Encode dataclass struct map keys by field position rather than field name, as Python field names can differ from their ARC-56 names
- Support struct fields and arguments with special names (e.g. `__slots__`)
- `decode_return_value` now returns dataclasses for nested structs, and for structs whose name differs from their generated class name (e.g. `my_struct`), which were previously returned as dicts
- Unnamed method arguments with a struct type are now typed as that struct
- An implicit nested struct gets a numeric suffix if its class name is already used by another struct
- Reject struct, field, method, argument and state names without any ASCII letters, digits or underscores with a clear error, as they can't be converted to an identifier
