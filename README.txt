Providence Operations v0.3 — local development only
Install: python -m pip install -r requirements.txt
Set environment variables PROVIDENCE_OFFICE_PASSWORD and PROVIDENCE_MAINTENANCE_PASSWORD to distinct strong passwords before first launch. Set SECRET_KEY to a persistent random secret. Run python app.py and open http://127.0.0.1:5000. Accounts office and maintenance are shared demo roles, not individual employee accounts. Passwords are initialized once in SQLite. Maintenance can submit receipts only, office can download and reconcile. JPEG/PNG/PDF up to 10 MB; file signatures checked, no malware scanning. Receipts stored in database. Do not use real data or expose publicly: needs individual accounts, PO access scoping, rate limiting, duplicate detection, correction workflow, backups, HTTPS and security testing. No live integrations. Syntax checked only; Flask unavailable in build environment.

V0.3: Office must approve a positive material limit before receipt entry. Purchase date must be on or after authorization date and not in the future. Approval changes logged; same-day ordering cannot be proven with date-only receipts. Over-limit receipts remain recordable and flagged. No card-provider enforcement. Existing POs require reauthorization if no authorization date. Duplicate detection remains pending.

V0.4: Housecall Pro job reference required for new POs; case-insensitive unique index prevents duplicate references. Existing references reopen the original PO. Remaining material authorization displayed on job and receipt screens. Back up existing database before upgrade; duplicate legacy references must be resolved before startup. Legacy blank references require manual cleanup.

V0.5 integration (development only)
Set HCP_WEBHOOK_TOKEN to a long random secret in the server environment.
Zapier: Housecall Pro Job Scheduled / Job Finished -> Webhooks by Zapier POST.
URL: https://YOUR-HOST/integrations/housecall-pro (placeholder, not live).
Header Authorization: Bearer YOUR_SECRET; Content-Type: application/json.
JSON fields: event (scheduled or finished), job_id (stable ID as string), address,
scope, employee, due (YYYY-MM-DD or empty). Map actual trigger fields using test data.
Repeated job IDs reuse the PO. Finished events do not close or authorize POs.
Test duplicate delivery, finish before schedule, invalid token, and missing ID.
Do not expose this development server publicly. Shared accounts, SQLite, receipt
storage, production security, backups and deployment still require work.
