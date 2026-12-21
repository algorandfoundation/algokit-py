## Fixes

- Support ARC-56 struct and struct field names that are not valid Python identifiers by renaming them to safe unique identifiers and mapping fields back to their ARC-56 names when decoding/encoding
- Generate struct classes in a deterministic order and handle implicit nested struct references and circular references
- Use tuples when encoding dataclass struct map keys
