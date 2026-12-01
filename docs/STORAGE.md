# Analyst note storage

Analyst records (status, disposition, note) are keyed by `caseKey`. There is no login, so storage is scoped by an anonymous per-browser workspace id.

## Where records live

| Mode | Where | Durable? | Who can see it |
|---|---|---|---|
| Browser | `localStorage` key `logsentinel.investigations.v1` | Until the browser data is cleared | Only that browser profile |
| Server | `.data/investigations.<workspaceId>.json` (base path overridable with `LOGSENTINEL_STORE_FILE`) | Survives refresh and server restart on a host with a writable disk | Only the browser that holds the workspace cookie |

Every save writes to the browser first, then sends the record to the server. Records are merged by newest `updatedAt` on load.

## What the server receives

In every mode, each save sends the whole record in a `PUT /api/investigations` request body: case key, status, disposition, **note text**, timestamp and the saved brief if there is one. No setting stops the browser from sending it.

| Mode | What the server does with it | Reply |
|---|---|---|
| Server storage on, writable disk | Writes it to the workspace file. | `persistedToDisk: true` |
| Server storage on, disk write fails (read-only hosts such as Vercel) | May keep a temporary copy in the memory of that server instance. It is not durable, is not shared with other instances and is scoped by the workspace cookie: while that instance lives, `GET` can return it to a browser holding the cookie. | `persistedToDisk: false` |
| `INVESTIGATION_STORAGE=browser` | Parses and validates it and echoes it back. The app writes nothing to disk or memory, sets no cookie and does not log the body. A route test checks this. What the hosting platform itself logs is outside the app and was not checked. | `persistedToDisk: false, disabled: true` |

A request refused by the rate limit, a size limit, validation or the workspace limit has also reached the server.

## Workspace boundary

- The first successful save sets an HttpOnly, SameSite=Lax cookie `ls_workspace` (random UUID, one year). The server reads only the file for that id.
- Two visitors of a shared preview get different ids and cannot read each other's notes. A request without a valid cookie reads nothing and never creates a file.
- The id is a bearer secret. Anyone who copies the cookie sees that workspace. Clearing cookies orphans the server file (the browser copy remains).
- The older shared file `.data/investigations.json` (from before workspaces) is claimed once by the first browser that saves a note after the upgrade: the server renames it to that browser's workspace file, so earlier local notes keep loading and no later visitor can read them. On a shared preview, run the upgrade with no legacy file present. Notes saved in a browser still load from `localStorage`.

## Save states shown in the UI

"Saved" names only storage that acknowledged the save.

| What happened | Text shown | Retry |
|---|---|---|
| Server wrote the file | Saved on server | no |
| Server wrote the file, browser storage failed | Saved on server. This browser could not keep a copy. | no |
| Browser saved, server could not write to disk | Saved in this browser. The server could not save it to disk; it received the note and may keep a temporary copy. | no |
| Browser saved, server storage off | Saved in this browser. Server storage is off: the note was sent to the server but not stored. | no |
| Browser saved, reply lost or unreadable (network error, 15 second timeout, malformed 2xx, 408/502/504 or any other unlisted error status) | Saved in this browser; server save unconfirmed. | yes |
| Browser saved, server refused (400, 413, 429, 500, 503) | Saved in this browser. The server did not save it: (reason). | 429, 500, 503 |
| Neither acknowledged a durable save (includes a lost reply when the browser write also failed, where the server may still have the record) | No save confirmed. Your text is kept on this page until you reload or close it. | yes |
| The server holds a newer version | Not saved: a newer version of this note exists (with its save time). Your text is kept on this page until you reload or close it. Retry re-stamps it and replaces the newer copy. (When another tab of this browser saved the case while you were editing, the dialog also offers "Use newer version", which loads that note instead.) | yes |
| Loaded from the server, and this browser has no copy of that version | Loaded from the server; this browser has no copy of this version. | no |

A failed, conflicting or in-progress edit that only this tab holds stays on screen, with Retry, when another tab writes or clears browser storage or records are reloaded. (A conflict can show Retry while an earlier request is still open; only the latest save's reply is applied.) If the incoming version of that case is strictly newer, the edit is shown as a conflict first, so Retry never replaces a newer note this tab has received without that warning. This also applies when the server had accepted the older save before the newer one was written. An open form with no unsaved edits shows a newer note another tab saves. An open form with unsaved edits shows the same conflict instead, Save is disabled, and only Retry replaces the newer note.

The last outcome of each case is kept in `localStorage` (`logsentinel.saveOutcomes.v1`: state and record time, no note text) and shown again after a refresh, on the detail screen, the "Last saved" line and the shared Wi-Fi comparison. It applies only to the exact record version it was written for. "Unconfirmed" is written before the request is sent, so a refresh during a save never reads as saved on the server. Loading records from the server never upgrades an outcome. If the browser could not write the record, no outcome is stored. A record with no stored outcome shows "Saved in this browser; server status not recorded." only when the browser holds that exact version. That includes notes saved by the previous release, which kept no outcome: even one it showed as "Saved on server" now makes no server claim (checked by saving with that release and opening it with this one). A case with no saved record shows "No saved record for this case". If the browser could not keep a copy and the reply was lost, a refresh shows either that, when the server never got the record, or the server-only wording below, when it did. Otherwise, such as a record that came only from the server, it shows "Loaded from the server; this browser has no copy of this version." with "Record time" instead of "Last saved"; this does not say the server wrote it to disk, because a load may return its temporary memory copy. Markdown exports state where the save landed beside the save time unless the server confirmed it on disk; "Unsaved changes" marks unsaved edits, failed saves and conflicts.

## Settings

- `INVESTIGATION_STORAGE=browser` turns server storage off: notes are stored only in `localStorage`, but each save still sends the record to the server, which does not store it. Leave it empty for the default (server storage on).
- `LOGSENTINEL_STORE_FILE` moves the base store path.
- `MAX_WORKSPACES` (default 500) caps server workspace files. Beyond it a first save gets 503 and the server does not store the note; existing workspaces keep saving.

## Limits

- Notes: 4000 characters; case key: 128 characters of `A-Z a-z 0-9 . _ : -`; request body: 64 KB. Oversized or malformed payloads are rejected, not truncated.
- Concurrent saves are serialized per workspace file, so parallel saves for different cases all survive. A save older than the stored record (by `updatedAt`) is ignored and the newer record is returned. Client-supplied timestamps more than 5 minutes ahead of the server clock are clamped.
- `PUT /api/investigations` is rate limited to 60 requests per minute per IP (see [which address counts](../README.md#request-limits)); excess gets 429 with `Retry-After`.
- Until a first save succeeds, the browser sends saves one at a time (the cookie is HttpOnly, so the response field `workspace: created|existing` confirms it). Two quick first saves therefore share one workspace.
- The in-memory fallback copy is kept only when a disk write fails.
- Not supported: authentication, multi-user accounts, sharing a workspace, multi-device sync, deletion on the server (deleting only clears the browser copy), and durable storage on read-only or multi-instance serverless hosts (the in-memory fallback is per instance).
- Add `.data/` to `.gitignore` so saved notes are never committed.
