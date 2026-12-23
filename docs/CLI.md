# SENTRA CLI

## Validate and inspect cases

```bash
uv run sentra cases validate <case.json-or-pack-directory>
uv run sentra cases list <pack-directory> [--objective <objective>] [--channel <channel>]
```

Validation checks Pydantic v2 contract fields, closed enums, unknown schema versions, extra fields,
and referenced `initial_state_fixture` files. Malformed JSON or missing references are reported as
invalid input; missing paths return exit status 2.

Example exit statuses:

- `0`: all discovered case records valid
- `1`: one or more discovered case records invalid
- `2`: no usable path or no case records found

## Export JSON Schemas

```bash
uv run sentra schema export [output-directory]
```

The default output directory is `schemas/v1`. The generated files describe the validation shape of
case, profile, request, decision, event, and result contracts. No model or simulator is invoked.
