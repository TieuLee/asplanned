# pike

`internal/awsmap/pikedata.json.gz` is generated from the AWS resource mappings
in [pike](https://github.com/JamesWoolfenden/pike) by James Woolfenden,
licensed under the Apache License 2.0 (see `LICENSE` in this folder).

- Source: `src/mapping/aws/resource/` at commit `d8b9bbeeb14af8f0b4f909f75687dfdbd3271259` (12 December 2026)
- Generator: `tools/genpike`

Changes made: the JSON files are combined into one compressed file; files with
the same name are merged; files that are malformed, list no apply actions, or
grant a whole service (such as `events:*`) are left out.
