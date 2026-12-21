# Security

## Reporting

Use GitHub's **private vulnerability reporting** on this repository (Security tab → Report a vulnerability) with a description and reproduction. Please do not open a public issue for a vulnerability. We acknowledge within three working days.

## Threat model (summary)

| Threat | Control |
|---|---|
| Leaked service-account key | One key per tenant, held only in Cloudflare secrets; single `gmail.modify` scope (no settings changes, no permanent deletion); documented rotation; **residual risk: every mailbox in that tenant is exposed with `gmail.modify` reach, which includes reading, sending directly and moving mail to Trash** |
| Leaked client access token | Short-lived access tokens bound to this server as audience (RFC 8707); refresh tokens rotate; revocation endpoint |
| Unauthorised principal | Upstream identity is Sign in with Google (`openid email`); only emails in `ALLOWED_PRINCIPALS` receive a token, and only from an account managed by that company's own Google Workspace (`hd`); everyone else is refused |
| Prompt injection through email bodies and attachments | Bodies and attachment text are returned as untrusted data; HTML stripped in both; sender addresses parsed per RFC 5322 so a display name never hides the real address; every tool description warns the model; no tool can send without a human-approved draft; drafts are plain text only, so what the human approves is what recipients read; label and Trash changes act on one thread or message at a time, refuse Spam and Gmail-managed labels, are reversible (Trash for 30 days), are limited per hour, and Trash is marked destructive so clients ask first |
| Cross-tenant leakage | A draft's attachments can only be copied from a message in the same mailbox, read as that mailbox. Every tool acts on exactly one `account`; `from` and reply references from another tenant are refused; the limit (two-call copy by the model) is documented, not hidden |
| Send-as spoofing | `from` must be in Gmail's Send-as list for that mailbox **and** in the operator allowlist; unverified aliases refused; Gmail's silent rewrite to the primary address is therefore unreachable |
| Duplicate send | Three-state send outcome; `failed` only when provably nothing was sent; an atomic claim lets one send of a draft through at a time; a durable ledger refuses a second send of the same draft |
| Runaway or hijacked client | 120 requests per minute per client token; 20 sends per hour and 100 per day per principal; 120 drafts per hour; 300 label or Trash changes per hour; counted atomically; every refusal audited |
| Sending without real approval | No direct send; only drafts the human was shown can be sent; sending limits; every send audited (see the threat model, T12) |
| Malicious or look-alike OAuth client | Client metadata documents are accepted only from the supported clients' hosts (the server never fetches one from anywhere else, nor any signing-key URL other than the one such a document names); open registration accepts only redirects to those hosts or to loopback, so an authorisation code cannot be sent to a stranger; registrations limited per source address |
| Hostile attachment | File names stripped of control and direction-override characters and path separators before they are shown or used; declared types reduced to plain `type/subtype`; Office files opened with a bounds-checked reader and a decompression budget; reads bounded (10 MB to extract text, 5 MB for images and PDFs, 50,000 characters returned); downloads always served as `application/octet-stream` attachments with `nosniff` and a sandboxing CSP, so nothing renders on the server's origin |
| Download link reaches the wrong person | The link is a bearer capability and needs no sign-in: 256 random bits, stored only as a hash, valid five minutes, taken atomically on first GET, refused if the principal has left the allowlist; it points at one attachment and the file is never stored. Whoever opens it first gets that file (threat model, T15) |
| Sending a file nobody approved | The draft preview lists every attachment; `send_draft` refuses unless `attachment_count` equals the files on the draft at send time, and lists them |
| Log leakage | Telemetry is content-free by construction (metadata only); the durable audit table has no column that could hold content; 90-day retention |
| Dependency compromise | Pinned lockfile, CI audit, egress limited in code to the exact Google requests the server makes (method and path: no direct send, no per-message trash, no bulk changes, no deletes), redirects refused, a CI grep for any other host |

## Repository safeguards

- Secret scanning with push protection, Dependabot alerts and security updates, and private vulnerability reporting are enabled.
- `main` is protected: the `verify` and `secrets` checks are required, force pushes and deletion are blocked, history is linear.
- GitHub Actions may run only GitHub-owned actions, with a read-only token; workflows from forks wait for maintainer approval.
- CI scans the full git history with a pinned, checksum-verified gitleaks on every push, and checks the tree against a private denylist of real company names (held as an encrypted repository secret, reported as file and line only).
- Nothing in this repository can deploy or configure a running server: deployments are made by the operator with their own Cloudflare credentials, which never touch GitHub.

## Enforcement is tested

A mutation suite disables each guard in turn (account allowlist in the registry and at the tool layer, HTML stripping, Gmail errors read as empty, the egress host, method and path rules, the principal and Workspace-domain gates, the send-as checks at draft and send time, the single-From and Sender checks, the atomic send claim and the sent-draft ledger, SENT-label confirmation, the ambiguous-send probe, header injection, plain-text-only drafts, the client metadata and registration policies, the label rules and read-back confirmation of the organising tools, the attachment checks (count confirmed at send, single-use and expiring download links, principal re-check, forced download type, safe file names, read and decompression limits, HTML stripping), the durable audit sink and its retention, and the request, sending, organising and registration limits). Each mutation must make the test suite fail. A green suite with a guard removed is itself a failing build.

## Incident response

`docs/runbook.md`: emergency stop in seconds, cutting one company off, key and secret rotation, revoking every client token, audit export.

## Status

Reading, drafting and sending are deployed and in use; labels, archive and Trash are deployed and tested, not yet exercised on a real mailbox. Phase 3 hardening is complete: durable audit log, rate limits, runbook, and an adversarial review whose nine confirmed findings are fixed and kept as regression tests (`docs/security-review.md`). An independent human security review follows.

Attachments (reading, download links, files on drafts) were added on 2026-12-22. They are tested against a fake Gmail and in the Workers runtime, were deployed the same day, and were built after the adversarial review: they have had no review beyond this project's own tests.
