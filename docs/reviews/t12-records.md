# T12 technical review of the report stream reader

**Disposition** — codex-interfaces confirms this narrow reader correction preserves the protected expectations in PRD §§07.1, 15.1 and C. This is a technical review only. It confers no owner approval or acceptance credit.

On run 50605484948 at d9de7ba7c54c5e59610363d3ee1fa4720ead5766 the original reader returned 5 with 68 cases and no missing cases. The failures were report.ok.text, report.ok.json and report.working.json. Each CLI command returned 0. Each recorded an empty diagnostics array and an exactly zero-byte file. The original report_views passed that stream to lines(), which split it into one invalid empty record. The original exit and captures remain unchanged.

The corrected branch accepts only empty text paired with the empty array. It agrees with the byte rule in tests/report/validate.py and the schema. Blank lines still fail. Nonempty streams, multiset comparison, priority, truncation, inventory, proof and Markdown requirements remain intact.

I ran `python3 -IBS tests/cli/test_transcripts.py` (8 passed) and `python3 -IBS tests/cli/transcripts.py "$P/controller.json" "$P/captures.jsonl"` (68 checked, no failures or omissions) on the original projection P. Independently, all 13 captured reports passed Draft 2020-12 validation, confirm_claims and exact compact report and JSONL byte comparisons. All 44 in-memory rejection checks failed as intended. Each empty case rejected whitespace, wrong types and a reported diagnostic. Each of the 10 nonempty cases rejected truncation to zero bytes and a trailing blank line. This offline replay cannot replace the hosted rerun, whole-tree evidence or strict verdict.

| SHA-256 subject | Digest |
| --- | --- |
| Original tests/cli/transcripts.py | fb91749ce98f513058f65cdae356af39003724298c47249477ad22ee0143b9d7 |
| Reviewed tests/cli/transcripts.py | 5cd2e6b50ad184761cecd326a8216d6bca66aa772b8299074da06a01e51636c5 |
| Reviewed tests/cli/test_transcripts.py | 52af3d628f8a30a7914030561430ff2ce8ec6eb2191ffa226abc438774a0d044 |
| Unchanged tests/cli/inventory.py | c53865968f3ae59443fdd067ad788181257ee17cb73d78f22d55c3c2f2c8c08d |
| Unchanged tests/report/validate.py | 9c56c07fdb2de31117ce66c50346f35219d57f2c9dcc5fe7734c3f9f2f8feeab |
| Controller | 4c29a73cee0190ce82589a32899635b59c5f117a720db2ee4baa81602dfc9c8e |
| Capture JSONL | a14cd66abad1a818775221afcc6f035edb231b752a25252a73c9eef7621557dd |
| Original verified.stdout | 2607513e00ac61f45fba3aa34c560ff8018d5f70d1c9ef039b7371577a19355f |
| Corrected offline reader stdout | 3a98c399fe35163ee294b991a23728ce23ff1c35c5d7974ebf466cf7e47379ad |
