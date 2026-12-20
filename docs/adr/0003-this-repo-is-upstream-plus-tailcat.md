---
status: superseded by ADR 0005 for what upstream is
---

# This repository is upstream plus a stack of Tailcat commits

`main` is upstream's latest release with this project's Tailcat commits on top. A new upstream release is taken by rebasing those commits onto it, and anything upstream accepts is dropped from the stack. Projects that use Tailcat take it from here, not from upstream directly, so there is one home for the code.
