## Fixes

- Prevent code injection in generated clients from untrusted ARC-32/ARC-56 app specs by sanitizing emitted identifiers, escaping string literals and docstrings, rejecting invalid OnComplete actions, and using a generated struct lookup instead of `globals()`
