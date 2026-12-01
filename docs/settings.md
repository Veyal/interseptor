# Settings

Open **Configure → Settings**. Search matches both section names and their contents; **Escape**
clears the search. In a narrow window the sections wrap into a row of buttons; on a phone they form a grouped list.

## Network

| Section | Use it for |
|---|---|
| Proxy & network | Listener addresses, optional proxy username/password (off by default), system proxy, upstream connections and CA trust, capture policy, background/telemetry suppression, and Invisible proxy. |
| TLS / CA | Local CA trust, origin certificate verification, passthrough, and host-specific TLS handling. |
| Mobile devices | Android and iOS device connection and setup helpers. |

Most desktop setups use the local proxy at `127.0.0.1:8080` and control UI at `127.0.0.1:9966`.
Read the active listener summary before changing a port. A remote or mobile client needs the correct
network access; changing the address alone is not sufficient.

Binding the proxy to `0.0.0.0`, a LAN address, or a bare port such as `:8080` with **Proxy authentication**
off makes it an open relay: anyone who can reach that port can send requests through this machine,
including to services on its own localhost. Interseptor says so rather than stopping you — phone testing
over a LAN is a supported setup — with a **Proxy: open to the network** chip on **Proxy & network**, a note
under the listener list, a row in the connection popover, the advisory `proxy_exposure` check in
`GET /api/readiness` (it never blocks a report), and one warning line in the log. Close it by turning on
**Proxy authentication** with a username and password, or by binding the listener to `127.0.0.1`. The
control UI and API are not exposed the same way: a non-loopback request without a valid API key is refused.

See [Proxy, TLS, and networking](proxy-and-tls.md) or [Mobile testing](mobile-testing.md) for
the connection-specific details.

## Testing

| Section | Use it for |
|---|---|
| Target scope | Include/exclude rules used by relevant History and intercept controls. |
| Out-of-band (OOB) | Enablement and configuration for the optional callback service. |
| Session / auth | Saved session headers and existing macro configuration. |
| Payloads & codecs | Project-scoped message codecs and the Decoder. |

Playbooks are not a setting: open **Recon → Playbooks** to read and select the test guides the
connected agent executes. Upstream proxy CA trust is under
**Proxy & network → Upstream proxy → Advanced trust settings**, separate from origin verification.

Scope and session settings belong to the project. Review them after importing or switching
projects. The passive **Session inspector** in History is separate from **Session / auth**;
the inspector reads existing captures and does not refresh a session.

## System

| Section | Use it for |
|---|---|
| Project & data | Active project, saved projects, the Findings editing switch, imports, exports, retention, and storage. |
| API & MCP | Client connections, API keys, network allowlist, and MCP contract information. |

**Findings editing** is **on by default**, so you can create, edit, delete, restore, and attach
evidence directly in the Findings panel. Toggle it off for **Agent-only lock** mode from either the
**Findings** header or **Settings → Project & data** when you want findings maintained solely by
agents over MCP and REST without accidental UI edits. It is a UI guard only, not access control: it
does not change what agents can do through `/api/findings` or MCP, and the setting itself can be
changed with `PUT /api/settings`.

For backups and migrations, choose the export format for the data you need to preserve.
A report, HAR, portable JSON, and a full project archive serve different purposes. See
[Projects and data](projects-and-data.md#export-formats).

The API & MCP panel exposes connection status and contract version/hash information for clients.
After an app update, reconnect clients that report stale capabilities. See [API & MCP](api-and-mcp.md).

## Save state and recovery

Settings show pending changes and save failures in place. Keep failed edits available, correct
invalid values, and use the displayed retry action. A background refresh should not be treated
as confirmation that an unsaved value reached the server.

Switching projects restarts the application and waits for the new project's identity. Pending
Notes, Findings, History notes, Settings changes, or revision restore can block the switch.
Use the project badge, the mobile **Project** action, or **Project & data** to enter the same
switching flow. See [Project boundaries](projects-and-data.md#project-boundaries).

## Appearance and shortcuts

The theme control lives in the top bar. **Jump to…** and **Ctrl/⌘+K** provide quick panel
navigation. Theme and presentation preferences are browser-wide; changing them does not change
the project's captured data.
