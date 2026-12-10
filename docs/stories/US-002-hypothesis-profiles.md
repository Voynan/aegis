---
id: US-002
title: Select a Hypothesis profile
prd: PRD-001
---

# US-002 — Select a Hypothesis profile

Contributors use a shorter run during development and a larger sample overnight.
The sampling policy is described in the [testing strategy](../tests.md#42-the-adversarial-suite).

- **US-002.AC1** — The `ci` profile uses 100 examples, randomized exploration and no per-example deadline.
- **US-002.AC2** — The `nightly` profile uses 10,000 examples, randomized exploration and no per-example deadline.
- **US-002.AC3** — With `HYPOTHESIS_PROFILE` unset, the suite loads `ci`.
- **US-002.AC4** — Setting `HYPOTHESIS_PROFILE=nightly` loads the nightly profile.
- **US-002.AC5** — Selecting an unknown profile raises Hypothesis's `InvalidArgument`.
