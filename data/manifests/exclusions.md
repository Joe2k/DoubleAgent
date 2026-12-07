# Sample exclusions (hand review)

`doubleagent data select` skips every sample listed here. One line per sample, in the
form ``- `<sample id>`: <reason>``. The sample id is the one in `selection.jsonl`.

Exclude as ambiguous (project guide, Ground truth):

- protestware;
- typosquats with no payload;
- samples whose only payload is a second stage that is now dead.

Selection already drops these automatically, so they don't need listing here:

- prebuilt x86 ELF;
- Windows-only;
- gated on a condition the sandbox cannot simulate;
- more than 3 dependencies;
- no install hook or import-time code.

## Excluded
