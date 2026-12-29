# OpenAPI 3.2 schemas

The OpenAPI Initiative's own JSON Schemas for OpenAPI 3.2 documents, unchanged, from
`https://spec.openapis.org/oas/3.2/`. Apache License 2.0, see `LICENSE`. `TestOpenAPIMatchesTheOfficialSchema`
checks the API document against them without going to the network.

| File | Published as |
| --- | --- |
| `schema-base.json` | `schema-base/2026-08-30` |
| `schema.json` | `schema/2026-08-30` |
| `dialect.json` | `dialect/2026-02-26` |
| `meta.json` | `meta/2026-02-26` |

To update: download the newer files over these. The test reads each file's own `$id`.
