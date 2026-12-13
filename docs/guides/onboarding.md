# Contributor onboarding

1. Read the [project scope](../product.md) and locate the relevant milestone in
   the [v1 checklist](../dev/v1-todo.md). The repository contains the M0 tooling,
   the [M1 pure core](../prds/PRD-002-pure-core.md), the [M2 crypto primitives](../prds/PRD-003-crypto-primitives.md)
   and the [M3 public API](../prds/PRD-004-public-api.md). Try the
   [usage guide](../usage.md) from this checkout.
2. From the repository root, set up the environment and run the suite.

   ```sh
   uv sync --locked --all-extras
   uv run pytest
   ```

3. Before proposing a change, look up the relevant [decision](../decisions.md)
   and the [definition of done](../roadmap.md). For changes to the format, read
   the [review requirements](../contributing.md#2-before-you-open-a-pull-request).
4. For a change to tested behaviour, follow the [testing strategy](../tests.md)
   and the [trace-check guide](../testing/trace-check.md). Include the failing and
   passing test evidence described in the [contributing guide](../contributing.md).
