# Differential Comparison

`tools/differential_compare.py` compares two validated capture bundles without sending traffic. Either origin may be a prototype, controlled reference WSUS, or imported research source; origin metadata is preserved in the output.

The comparator:

- pairs exchanges deterministically by method, path, normalized SOAP action, and occurrence;
- reports unpaired exchanges and sequence differences;
- compares status, raw headers, normalized headers, payload structure/identity, lengths, and encoding-visible differences;
- ignores only the explicitly listed volatile headers (`Date` and `X-Correlation-ID` by default);
- uses XML C14N2, canonical JSON, newline-normalized text, or exact binary SHA-256;
- emits machine-readable JSON and a human-readable report;
- preserves both source bundles unchanged;
- states that timing is unavailable when capture-bundle v1 has no timing field.

```bash
python tools/differential_compare.py prototype.json reference.json \
  --json-output comparison.json \
  --report-output comparison.txt
```

The tool has equal and intentional-difference automated coverage. No reference WSUS bundle currently exists, so reference-derived compatibility evidence and conclusions remain blocked rather than simulated.
