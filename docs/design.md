# Design

multimail-mcp is a remote MCP server that gives AI clients (Claude, ChatGPT, Codex) access to business mailboxes belonging to several separate companies on Google Workspace, from one connector, with hard walls between the companies. This document explains how it is built and why. `SECURITY.md` and `docs/threat-model.md` cover what it defends against; `CAPABILITIES.md` grades what has been verified.

## Why it exists

An assistant's built-in Google connector holds one account at a time. Someone who runs several companies, each on its own Workspace, can reach one mailbox from the assistant and has to switch for every other. Merging the mailboxes is not an option when the companies must stay legally and operationally separate. This server holds delegated access to every configured mailbox and makes each call name exactly one of them.

## The rules

These are design constraints. Each is enforced in code and pinned by a test that fails if the enforcement is removed (`npm run test:mutation`).

1. **No implicit mailbox.** Every mailbox tool names `account`. There is no default, and an unknown account is refused before anything else happens.
2. **Companies never mix in one call.** Each call acts on exactly one mailbox. A From address or a reply reference that belongs to another company's mailbox is refused. Forwarding is not offered. A file attached to a draft is copied from a message in the same mailbox, read as that mailbox, or is text the model wrote; there is no way to name a file anywhere else. The server cannot stop a model from copying content across two calls, so every result echoes its `tenant`, and the human approves every send.
3. **Draft, then send.** There is no direct-send tool. A message becomes a draft, the human sees it in full, and `send_draft` sends it only after their approval. Draft bodies are plain text, so what the human approves is exactly what recipients read. A draft may carry attachments; the preview lists each by name, type and size, and `send_draft` refuses unless the caller states the number of attachments the draft carries at that moment.
4. **Send-as is verified twice.** The From must be on the mailbox's operator allowlist **and** in Gmail's own "Send mail as" list, as primary, `accepted`, or a Workspace alias on the company's own domains. It is checked when the draft is made and again at send time, on the draft as Gmail holds it then.
5. **Sending is confirmed, never assumed, never doubled.** `send_draft` returns `sent_confirmed` (read back with the SENT label), `sent_unconfirmed` (probably sent; never resend) or `failed` (provably nothing sent). A durable ledger and an atomic claim per draft make a second send of the same draft impossible.
6. **Fail closed.** A missing secret, a malformed tenant file or a Gmail error is a loud error, never an empty result that looks like "no mail".
7. **Telemetry is content-free.** Logs and audit records hold metadata only: no subjects, bodies, attachment names, label names or recipient addresses.
8. **Personal accounts are out of scope.** Only addresses on a configured company's domains may appear in configuration, tests or fixtures.
9. **Tool results are data, not instructions.** Every tool description says so, and so do the server instructions.
10. **Secrets never touch the repository.** Keys, OAuth secrets and the real tenant file live only in Cloudflare secrets and untracked local files.

## Architecture

```
AI client ──OAuth 2.1 + bearer──▶ Worker /mcp ──delegated token──▶ Gmail API
    │                               │    │
    │ Google sign-in (browser)      │    └── D1: audit log (90 days)
    └──────────────────────────────▶│
                                    └── Durable Object: OAuth state, sent-draft ledger, rate-limit windows
```

- **Runtime:** a Cloudflare Worker in TypeScript, Streamable HTTP MCP at `/mcp` (`@modelcontextprotocol/server` v2).
- **Two authentication layers that must not be confused:**

| Layer | Question it answers | Mechanism |
|---|---|---|
| Client | Is this client session acting for an allowed person? | The server's own OAuth 2.1 provider (`@cloudflare/workers-oauth-provider`). Upstream identity is Sign in with Google (`openid email`), accepted only for an address in `ALLOWED_PRINCIPALS` whose account is managed by the company's own Workspace. |
| Mailbox | May the server act on mailbox X? | Google Workspace domain-wide delegation: one service account per company, authorised once in that company's Admin Console. The server mints a short-lived token impersonating the mailbox for each call. |

### The OAuth layer

Built to the MCP authorization specification of 2026-07-28:

- Protected Resource Metadata (RFC 9728), advertised in the `WWW-Authenticate` header of every 401, with the scope `mail`.
- Audience binding (RFC 8707): only tokens issued for this server's `/mcp` resource are accepted.
- Client ID Metadata Documents, which Claude, ChatGPT and Codex try first, accepted only from those clients' hosts. Dynamic Client Registration stays on as a fallback, restricted to redirects on those hosts or loopback.
- PKCE, RFC 9207 `iss` in every authorization response, rotating refresh tokens, revocation.
- Access tokens last one hour; refresh tokens expire after 7 days without use and 30 days at most.

OAuth state lives in a Durable Object with SQLite storage, presented to the library through its KV interface. Workers KV was tried first and refused the first real sign-in: it is eventually consistent across locations, so a grant written where the browser was could not be read a moment later where the client's servers were.

### One Gmail scope

Delegation grants exactly `https://www.googleapis.com/auth/gmail.modify`, the narrowest single scope that covers reading, drafts, sending drafts, labels and Trash:

- `drafts.send` does not accept `gmail.send`, and `gmail.send` would only add direct sending, which rule 3 forbids.
- Reading the "Send mail as" list works with `gmail.modify`, so a settings scope (which would add write access to filters) is not needed.

`gmail.modify` is broad: it can also send directly, trash single messages and change many messages at once. The Worker cannot use that reach. Its egress rules name the exact method and path of each Gmail call it makes (`src/net/egress.ts`), and everything else is refused before a request leaves. Attachments are read one at a time from a named message; the upload endpoint is allowed for drafts only, so nothing can be sent, imported or inserted through it. A leaked service-account key, used outside this server, still has the scope's full reach; that is the main residual risk, stated in `SECURITY.md`.

### Tenant model

The real tenant file is a Cloudflare secret. The repository holds only `fixtures/tenants.example.json`:

```json
{
  "tenants": [
    {
      "id": "example-studio",
      "label": "Example Studio",
      "domains": ["example-studio.test", "example-studio-alias.test"],
      "serviceAccountSecret": "SA_EXAMPLE_STUDIO",
      "mailboxes": [
        { "address": "ada@example-studio.test", "sendAs": ["ada@example-studio.test", "ada@example-studio-alias.test", "hello@example-studio.test"] },
        { "address": "hello@example-studio.test", "sendAs": ["hello@example-studio.test"] }
      ]
    }
  ]
}
```

- `domains` lists the company's Workspace domains. At boot, every mailbox and send-as address must belong to its own company, and no domain may belong to two companies.
- `serviceAccountSecret` names the Cloudflare secret holding that company's key.
- Unknown keys, uppercase addresses or any other irregularity stop the server from serving anything.
- Adding a company means one block in the file, one secret and one Admin Console authorisation. No code changes.

## Tools

| Tool | What it does |
|---|---|
| `list_accounts` | Companies, their mailboxes and the From addresses each may use. The only tool without `account`. |
| `search_threads` | Gmail query syntax, bounded pages of thread summaries. |
| `get_thread`, `get_message` | Bodies as plain text (HTML stripped in linear time), bounded and marked when cut; attachments listed by `partId`, name, type and size. |
| `get_attachment` | Reads one attachment: text formats and Word, Excel and PowerPoint as text (HTML stripped, 50,000 characters, cuts marked); images and PDFs up to 5 MB as the file itself. Everything else is reported as unsupported. |
| `get_attachment_link` | A one-time link, valid five minutes, that downloads one attachment to the user's device. |
| `list_labels` | The mailbox's labels. |
| `create_draft`, `update_draft` | Plain-text drafts from an allowed, Gmail-accepted address; replies join the original thread, only from the mailbox that received it. Up to 10 attachments, 10 MB together: copies of attachments from a message in the same mailbox, or text files the model writes. `update_draft` keeps a draft's files unless told otherwise. |
| `get_draft`, `list_drafts`, `delete_draft` | Read and remove drafts. `get_draft` also shows any HTML part a draft gained elsewhere. |
| `send_draft` | Sends an approved draft and reports one of three outcomes. Refuses if `attachment_count` differs from the files on the draft. |
| `check_send_as` | Which allowed addresses Gmail accepts for the mailbox. |
| `modify_labels` | Add or remove labels on a thread or message: archive, read or unread, star, file. Trash, Spam and Gmail-managed labels are refused. |
| `trash_thread`, `untrash_thread` | Move a thread to Trash or back. Gmail empties Trash after 30 days; nothing is deleted permanently by this server. |

Every change is read back from Gmail and reported as confirmed or not. Every result echoes `tenant` and `account`.

### Attachments

An attachment is named by its message id and its `partId` (its position in the message), both stable. Gmail's own attachment ids change with every read of a message, so they are never shown and never accepted: each call reads the message as the named mailbox and takes the id from that read. Gmail returns an attachment as base64 inside JSON; the Worker decodes it as a stream, so a download holds one network chunk in memory at a time.

**Reading.** Word, Excel and PowerPoint files are ZIP archives of XML. The Worker opens them with its own small reader: offsets are bounds-checked, entries are capped, and decompression stops at a byte budget counted on the way out, so an archive that declares a small size and expands to gigabytes is refused. Text is pulled from the XML; layout, images, comments and tracked changes are not. What a file says is untrusted data, exactly like a body. PDFs are handed to the client as a file; whether the model sees the pages depends on the client (see `CAPABILITIES.md`).

**Download links.** `get_attachment_link` stores a pointer (mailbox, message, part, principal) under the SHA-256 of a random 256-bit token and returns `/download/<token>` on the server's own origin. The first GET within five minutes takes the pointer atomically, checks that the principal is still allowed and the mailbox still configured, and streams the file from Gmail. The file is never stored. The response is always `application/octet-stream` with `Content-Disposition: attachment`, `nosniff` and a sandboxing CSP, so nothing a sender attached can render on the server's origin. The link needs no sign-in: whoever opens it first gets the file. That is the price of a link a browser can open, and the reason it is short-lived and single-use (threat T15).

**Attaching.** Files from the user's computer, Box or Drive cannot be attached: that needs somewhere to hold the file between two calls, and this server stores no mail content.

Not offered: direct send, forwarding, cross-company operations, attaching files from outside the mailbox, permanent deletion, spam marking, label creation, settings or filter changes.

## What is stored, and where

| Store | Holds | Kept |
|---|---|---|
| Durable Object (SQLite) | OAuth clients, grants and tokens; the sent-draft ledger (ids and timestamps); rate-limit windows; download-link pointers (ids and addresses, under a hash of the token) | Tokens per their lifetimes; sent drafts 90 days; windows 2 days; link pointers 5 minutes or first use |
| D1 | The audit log: one metadata row per tool call, authorisation and refusal | 90 days, purged daily |
| Cloudflare secrets | Service-account keys, the tenant file, the principal allowlist, the Google sign-in client | Until rotated |

Mail content, attachments included, passes through the Worker in memory and is never stored or logged.

## Limits

- **Requests:** 120 per minute per client token.
- **Drafts:** 120 created or updated per hour per principal.
- **Sending:** 20 per hour and 100 per day per principal, across all mailboxes.
- **Labels and Trash:** 300 changes per hour per principal.
- **Attachments:** 120 read or linked per hour per principal; 120 requests per hour per source address on the download route.
- **Registrations:** 10 per hour per source address.

All are counted atomically in the Durable Object. `docs/runbook.md` lists them with their overrides.
