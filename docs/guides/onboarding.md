# Contributor onboarding

1. Read the [project scope](../product.md) and locate the relevant milestone in
   the [v1 checklist](../dev/v1-todo.md). The repository contains the M0 tooling,
   the [M1 pure core](../prds/PRD-002-pure-core.md), the [M2 crypto primitives](../prds/PRD-003-crypto-primitives.md),
   the [M3 public API](../prds/PRD-004-public-api.md),
   [M4 frozen vectors](../prds/PRD-005-format-freeze.md),
   [M5 rotation](../prds/PRD-006-rotation.md) and the
   [M6 CLI](../prds/PRD-007-cli.md). Try the
   [file example](../../README.md#sixty-seconds) from this checkout.
2. From the repository root, set up the environment and run the suite.

   ```sh
   uv sync --locked --all-extras
   uv run aegis --help
   uv run pytest
   ```

3. Before proposing a change, look up the relevant [decision](../decisions.md)
   and the [definition of done](../roadmap.md). For changes to the format, read
   the [review requirements](../contributing.md#2-before-you-open-a-pull-request).
4. For a change to tested behaviour, follow the [testing strategy](../tests.md)
   and the [trace-check guide](../testing/trace-check.md). Include the failing and
   passing test evidence described in the [contributing guide](../contributing.md).
