# Ingestion (Block B)

How Veritas turns a client export into the normalized ledger the audit pipeline
runs on, what it rejects and why, and the preview/accept API that lets a client
see the result before anything is stored.

Code: `app/uploads/` (transport, gates, errors, preview API) and
`app/audit/normalize.py` + `app/audit/profiles.py` (parsing, aliases, validation).

## 1. Accepted formats

| Extension | Accepted `Content-Type` | Parser |
| --- | --- | --- |
| `.csv` | `text/csv` | `csv` module, delimiter sniffed from `, ; \t \|` |
| `.json` | `application/json` | JSON (object, array, or `{records: [...]}`-style envelope) |
| `.ndjson` | `application/x-ndjson`, `application/json` | one JSON object per line, parsed by the JSON parser |
| `.xlsx` | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` | openpyxl, sandboxed subprocess |
| `.parquet` | `application/vnd.apache.parquet`, `application/octet-stream` | pyarrow |

Anything else is rejected with HTTP 415. `.ndjson` is aliased to the JSON parser
inside `normalize()` (`_EXT_ALIASES`), so callers may pass `kind="ndjson"` — the
preview endpoint does exactly that, deriving `kind` from the file extension.

## 2. The three validation gates

Every upload passes them in order; nothing trusts the client's claim about a file.

1. **Type allowlist** (`validation.check_type_allowlist`) — filename extension and
   declared `Content-Type` must both be allowed *and* agree. 415 on an unknown
   extension, 422 on a mismatch.
2. **Content sniffing** (`validation.sniff_content`) — the first bytes must not
   contradict the extension. Binary signatures (ZIP/OOXML, `PAR1`), NUL bytes and
   binary control-byte density are rejected. CSV is **not** required to be UTF-8:
   latin-1 / Windows-1252 exports are accepted and the detected encoding is
   reported on the normalized view (see §3).
3. **Safe parse** (`service.run_safe_parse`) — CSV/JSON/XLSX are parsed in a
   sandboxed subprocess with a timeout, so a hostile or corrupt file cannot take
   the service down. A failure here quarantines the upload (`rejected_upload`).

Transport-level rejections (malformed multipart, wrong type, oversized) return 4xx
with **no** database row; quarantined files create a `rejected_upload` row so
`GET /api/v1/uploads/{id}` can report why.

## 3. Normalization behaviour

`normalize(content, kind=..., source=..., options=...)` returns:

```json
{
  "table": "ledger",
  "columns": ["user_id", "username", "role"],
  "rows": [{"user_id": "u-1", "username": "jsmith", "role": "admin"}],
  "row_count": 1,
  "source": "ledger.csv",
  "format": "csv",
  "schema_version": 1,
  "encoding": "latin-1",
  "delimiter": ";",
  "sheet": null,
  "header_row": 1,
  "issues": []
}
```

* **Encoding** — UTF-8 (BOM-aware) first, UTF-16 when a UTF-16 BOM is present,
  then latin-1 as a lossless last resort. A fallback is never silent: it is
  reported in `encoding` and as an `encoding_fallback` issue.
* **Delimiter** — sniffed from the header line for CSV; recorded in `delimiter`.
* **Headers** — BOMs and stray whitespace stripped, repeated inner whitespace
  collapsed, blank headers named `column_<n>`, duplicates suffixed `_2`, `_3` …
  Each fix is an `issue`, never a silent overwrite.
* **Ragged rows** — kept and flagged (`ragged_row`) rather than reshaped.
* **XLSX** — the tabular sheet is chosen automatically (the first sheet with a
  header row and data) unless the profile pins one; `sheet` and `header_row` are
  reported.
* **JSON** — a bare array, a single object, an envelope key
  (`records`, `rows`, `ledger`, `data`, `items`, …) or NDJSON all normalize to the
  same single table.

## 4. Errors vs issues

Two distinct lists, both structured and client-safe:

* **`issues`** — normalization did something the client should know about but the
  file was read (`blank_header`, `duplicate_header`, `ragged_row`,
  `encoding_fallback`, `empty_sheet`, `ambiguous_alias`).
* **`errors`** — the file cannot be used as-is (`parse_error`, `not_text`,
  `missing_required_field`, `unsupported_type`, `type_mismatch`, …). The preview
  returns 422 when parsing fails; a missing required field is reported in `errors`
  while still returning the parsed rows.

Every object has the same shape — all keys always present, so a UI never has to
branch on absence:

```json
{
  "code": "missing_required_field",
  "message": "The PCI-DSS profile requires a 'transaction_id' column, which is not in this file.",
  "file": "ledger.xlsx",
  "sheet": "Access Ledger",
  "row": null,
  "column": "transaction_id",
  "value": null,
  "rule": "PCI-DSS.ingest.required_fields",
  "hint": "Rename the column, or add its alias to the ingest profile."
}
```

Stable codes (`app/uploads/errors.py:CODES`): `unsupported_type`,
`type_mismatch`, `malformed_multipart`, `missing_tenant`, `oversized_upload`,
`not_text`, `parse_error`, `empty_file`, `no_tabular_data`, `duplicate_header`,
`blank_header`, `ragged_row`, `missing_required_field`, `unknown_field`,
`ambiguous_alias`, `encoding_fallback`, `empty_sheet`.

## 5. Ingest profiles

Each rule set carries an `ingest:` block (`rules/iso27001.yaml`,
`rules/pci-dss.yaml`) declaring the canonical fields an audit expects, which are
`required`, and the source-column aliases that map onto them.

* ISO 27001 requires `user_id`.
* PCI-DSS requires `transaction_id`.
* Aliases are matched case-insensitively with whitespace and punctuation ignored
  (`User ID`, `user_id`, `userId` all match).
* An alias only renames when the canonical column is not already present;
  otherwise it is recorded as an `ambiguous_alias` issue and nothing is
  overwritten.

Profiles are versioned with the rule set (`profile_version` in the preview
response). Adding a field or alias is a YAML edit — no code change.

## 6. Preview / accept API

### `POST /api/v1/uploads/preview`

Read-only: it parses, applies the profile and validates **in memory**. No uploads
row, no storage object, no audit run — the temp file is deleted on every exit
path, including early 4xx returns.

Multipart form fields:

| Field | Required | Notes |
| --- | --- | --- |
| `file` | yes | the part must be named `file` |
| `tenant_id` | **yes** | UUID, same requirement as `POST /api/v1/uploads` |
| `standard` | no | `ISO-27001` (default) or `PCI-DSS` |

```bash
curl -sS -X POST "http://localhost:8000/api/v1/uploads/preview" \
  -F tenant_id=7f9d1b3e-0000-4000-8000-00000000000b \
  -F standard=ISO-27001 \
  -F file=@ledger.csv
```

200 response:

```json
{
  "preview": true,
  "persisted": false,
  "tenant_id": "7f9d1b3e-0000-4000-8000-00000000000b",
  "filename": "ledger.csv",
  "format": "csv",
  "standard": "ISO-27001",
  "profile_version": 1,
  "row_count": 2,
  "column_count": 3,
  "columns": ["user_id", "username", "role"],
  "fields_matched": {"user_id": "User ID"},
  "fields_missing": [],
  "unmatched_columns": [],
  "renamed_columns": {},
  "encoding": "latin-1",
  "delimiter": ";",
  "sheet": null,
  "issues": [],
  "errors": [],
  "sample_rows": [{"user_id": "u-1", "username": "jsmith", "role": "admin"}]
}
```

Failures return `{"detail": "<one-line summary>", "errors": [...]}` with
400 (malformed multipart), 413 (over the 100 MB cap), 415 (type not allowed),
422 (tenant missing/invalid, content mismatch, unparseable, unknown standard).

### `POST /api/v1/uploads/{upload_id}/accept`

The confirm step for an already-stored upload. It runs the same persisted path as
`POST /api/v1/uploads/{upload_id}/audit` (body: `tenant_id`, `standard`) and adds
`"accepted": true` to the 201 response. Re-accepting an upload that already has a
run is still 409, exactly as before.

Typical flow: `POST /uploads` → `POST /uploads/preview` (optional re-check on the
stored copy) → `POST /uploads/{id}/accept`.

## 7. Limits and non-goals (Block B part 1)

* One file part per request; 100 MB hard cap enforced on the stream.
* One table per file — a ledger split across files is uploaded per file.
* No column type coercion beyond string/number as declared by the profile; the
  audit rules do their own value checks.
* Real client data stays gated on the owner's DPA/POPIA review (Block D); every
  fixture in `tests/fixtures/` is synthetic.
