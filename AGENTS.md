# Aegis development with Codex

Use Superpowers for every development task in this repository. Start with
`superpowers:using-superpowers` and apply the skills relevant to the task. The
Superpowers plugin supplies these skills. The project's [local skills](.agents/skills/)
provide `git-commit` and `diary`.

## Project context

Start with the [documentation index](docs/README.md). Consult the
[v1 checklist](docs/dev/v1-todo.md) for milestone status and the
[roadmap](docs/roadmap.md) for each milestone's definition of done. The normative
design documents take precedence over working plans. Record lasting design decisions
in the [decision log](docs/decisions.md).

## Development workflow

Follow the [milestone rules](.claude/rules/milestone-specs-and-plans.md) and
[testing rules](.claude/rules/tdd-and-testing.md) in Codex. Use the Superpowers skills
available in the Codex session.

- For each milestone, use `superpowers:brainstorming` for the spec and
  `superpowers:writing-plans` for each implementation plan. Obtain the author's approval
  for the spec before planning and for each plan before executing it. Keep these
  working files under `docs/dev/superpowers/`, as specified in the milestone rules.
- Execute approved plans inline with `superpowers:executing-plans`. Use subagents
  only at the author's request. Creating commits, branches or worktrees requires
  the author's authorization.
- For every code change, use `superpowers:test-driven-development`. Run the test,
  confirm it fails for the intended reason, then implement the change and rerun it.
- Link every new test to the documented criterion or requirement it verifies. Follow
  the [test traceability rule](.claude/rules/tdd-and-testing.md#trace-every-new-test)
  to mark the test, run `trace-check` and confirm its location in the generated matrix.
- Before reporting completion, use `superpowers:verification-before-completion`
  and show the relevant results. The [contributing guide](docs/contributing.md)
  covers environment setup, local checks and review requirements.
