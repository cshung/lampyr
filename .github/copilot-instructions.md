# Copilot instructions

## Compatibility

- Backward compatibility is not required before v0.10.0. Do not add migration or compatibility code unless the user explicitly requests it.
- At v0.10.0, raise backward-compatibility policy with the user before making compatibility-affecting changes.

## GitHub Agentic Workflows

- Start from the closest [upstream gh-aw example](https://github.github.com/gh-aw/gallery/), such as the [PR finisher](https://github.com/github/gh-aw/blob/main/.github/workflows/pr-finisher.md). Read it before designing the workflow, and cite the example in the workflow source.
- Prefer native triggers, tools, and safe outputs. Keep repository-specific changes small.
- Keep necessary scripts short and single-purpose. Do not build custom selection, review-scanning, checkpointing, or publishing frameworks, or hide large scripts behind YAML anchors.
- If an upstream pattern cannot meet a requirement, explain the gap and ask before adding custom orchestration.
