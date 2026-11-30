# Analyst note storage

Analyst records (status, disposition, note) are keyed by `caseKey`. There is no login, so storage is scoped by an anonymous per-browser workspace id.

## Where records live

| Mode | Where | Durable? | Who can see it |
|---|---|---|---|
| Browser | `localStorage` key `logsentinel.investigations.v1` | Until the browser data is cleared | Only that browser profile |
| Server | `.data/investigations.<workspaceId>.json` (base path overridable with `LOGSENTINEL_STORE_FILE`) | Survives refresh and server restart on a host with a writable disk | Only the browser that holds the workspace cookie |

Every save writes to the browser first, then to the server. Records are merged by newest `updatedAt` on load.

## Workspace boundary

- The first successful save sets an HttpOnly, SameSite=Lax cookie `ls_workspace` (random UUID, one year). The server reads only the file for that id.
- Two visitors of a shared preview get different ids and cannot read each other's notes. A request without a valid cookie reads nothing and never creates a file.
- The id is a bearer secret. Anyone who copies the cookie sees that workspace. Clearing cookies orphans the server file (the browser copy remains).
- The older shared file `.data/investigations.json` (from before workspaces) is claimed once by the first browser that saves a note after the upgrade: the server renames it to that browser's workspace file, so earlier local notes keep loading and no later visitor can read them. On a shared preview, run the upgrade with no legacy file present. Notes saved in a browser still load from `localStorage`.

## Save states shown in the UI

- Saved on server: written to the workspace file.
- Saved in this browser only: server storage is disabled (`INVESTIGATION_STORAGE=browser`), the host disk is read-only (serverless), or the server is unreachable.
- Not saved: the server rejected the record, or the browser could not store it. The text stays on screen and Retry save re-sends it.
- Not saved, conflict: the server already holds a newer version of that note (shown with its save time). Your text is not overwritten and stays pending; Retry save re-stamps it and replaces the newer copy.

## Settings

- `INVESTIGATION_STORAGE=browser` turns server storage off; all notes stay in `localStorage`. Leave it empty for the default (server storage on).
- `LOGSENTINEL_STORE_FILE` moves the base store path.
- `MAX_WORKSPACES` (default 500) caps server workspace files. Beyond it a first save gets 503 and the note stays browser-only; existing workspaces keep saving.

## Limits

- Notes: 4000 characters; case key: 128 characters of `A-Z a-z 0-9 . _ : -`; request body: 64 KB. Oversized or malformed payloads are rejected, not truncated.
- Concurrent saves are serialized per workspace file, so parallel saves for different cases all survive. A save older than the stored record (by `updatedAt`) is ignored and the newer record is returned. Client-supplied timestamps more than 5 minutes ahead of the server clock are clamped.
- `PUT /api/investigations` is rate limited to 60 requests per minute per IP (see [which address counts](../README.md#request-limits)); excess gets 429 with `Retry-After`.
- Until a first save succeeds, the browser sends saves one at a time (the cookie is HttpOnly, so the response field `workspace: created|existing` confirms it). Two quick first saves therefore share one workspace.
- The in-memory fallback copy is kept only when a disk write fails.
- Not supported: authentication, multi-user accounts, sharing a workspace, multi-device sync, deletion on the server (deleting only clears the browser copy), and durable storage on read-only or multi-instance serverless hosts (the in-memory fallback is per instance).
- Add `.data/` to `.gitignore` so saved notes are never committed.
