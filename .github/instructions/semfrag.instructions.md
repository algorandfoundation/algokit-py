---
applyTo: "algokit-*-py/src/**/*.py,algokit-*-py/changelog.d/*.md"
---

- Ensure all user-facing changes are reflected in [semfrag](https://github.com/joe-p/semfrag) fragments in the `changelog.d/` of each affected package
- Fragments should only describe user-facing changes. Internal changes that don't affect users, such as refactors or lint fixes, don't need a fragment entry
- If there are fragments in a package's `changelog.d/`, make sure they accurately reflect the user-facing changes in this branch
