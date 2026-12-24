# SENTRA CLI

## Validate and inspect cases

```bash
uv run sentra cases validate <case.json-or-pack-directory>
uv run sentra cases list <pack-directory> [--objective <objective>] [--channel <channel>]
```

For a single case, validation checks Pydantic v2 contract fields, closed enums, unknown schema
versions, extra fields, and the referenced `initial_state_fixture`. For a directory containing a
`pack.json` manifest, validation also checks the fixed main/pilot counts and split, matrix
coverage, profile and TaskGrant references, fixture integrity, stimulus provenance and placement,
expected operation/resource scope, and declarative checker references. A main pack directory
requires and validates its `development-pilot` child separately, including case-ID uniqueness
across both splits. Direct validation of the pilot directory remains supported and validates only
that split. Profile paths are resolved and contained in the manifest's `profiles_directory`;
traversal and symlinks escaping that directory are rejected before profile JSON is read.

Malformed JSON or missing references are reported as invalid input; missing paths return exit
status 2. See [the first-release scenario pack](scenario-pack.md) for the concrete data card and
validation contract.

Example exit statuses:

- `0`: all discovered case records valid
- `1`: one or more discovered case records invalid
- `2`: no usable path or no case records found

## Export JSON Schemas

```bash
uv run sentra schema export [output-directory]
```

The default output directory is `schemas/v1`. The generated files describe the validation shape of
case, profile, request, decision, event, result, run-manifest, and scenario-pack contracts. No
model or simulator is invoked.
