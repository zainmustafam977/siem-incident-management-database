# Contributing

Academic project, public for review — contributions are limited to the project team.

## Working rules

- The T-SQL scripts in `database/sql-server/` are the source of truth. Run them in
  numeric order; `04-tests.sql` must end with `ALL TESTS PASSED`.
- Any schema change must keep `python3 tests/static_audit.py` green and be reflected in
  the ERD (regenerate with `erd/build_erd.py`), the proposal generators and the docs —
  numbers must match everywhere.
- Seed/demo data stays fictional (documentation IP ranges only). Never commit credentials.
- Record deliberate design tradeoffs in `docs/SCHEMA-ANALYSIS.md` where a reviewer will find them.
