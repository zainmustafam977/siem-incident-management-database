# Security Policy

This is a private academic project. The schema itself is security-focused:

- Users store no passwords — authentication belongs to the identity provider; only the
  external IdP subject claim is kept, protected by dynamic data masking.
- Row-level security scopes incidents, alerts and assets by department.
- Least-privilege database roles (`siem_app`, `siem_ingestor`, `siem_readonly`,
  `siem_auditor`) with `DENY` rules preventing audit, timeline and evidence mutation.
- The audit log is append-only and SHA2-256 hash-chained; `usp_VerifyAuditChain`
  detects tampering.
- Seed data is fictional and uses documentation IP ranges only.

## Rules for contributors

- Never commit credentials, connection strings with passwords, private keys or real
  personal data.
- Keep demo/seed data fictional.
- Report any security concern privately to the project team instead of opening a public issue.
