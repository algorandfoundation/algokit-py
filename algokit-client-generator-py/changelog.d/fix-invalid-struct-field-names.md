## Fixes

- Support ARC-56 struct and struct field names that are not valid Python identifiers by renaming them to safe unique identifiers and mapping fields back to their ARC-56 names when decoding/encoding
- Generate struct classes in a deterministic order, handle implicit nested struct references, and reject circular struct references with a clear error
- Struct, field and argument names containing non-ASCII characters are now also renamed to ASCII identifiers (e.g. `größe` becomes `gr_e`), which changes the generated names for app specs that use them
- Use tuples when encoding dataclass struct map keys
- Support struct fields and arguments with special names (e.g. `__slots__`)
