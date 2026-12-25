# Security

## Reporting a vulnerability

Report a vulnerability privately through **Security > Report a vulnerability** on this repository. Do not open a public issue for it.

Include what an attacker controls (for example an agent name in the tenant, an edited CSV or log, or a file in the tool's folder), the steps to reproduce, and what happens. Leave out tenant ids, tokens and other details of your organization.

There is one version of the tool, the `main` branch, and fixes are made there. The [changelog](CHANGELOG.md) lists each fix once it is on `main`.

## What the tool protects against

- **Tenant data is treated as untrusted.** Agent names, descriptions, tool and server names, and links come from people and services in the tenant. Values put into Graph filters, URL paths and hunting queries are escaped or checked against the form of an id first. The console opens only `https` addresses it builds itself: pages of the Microsoft Defender portal and this repository's page. Exports neutralize cells that Excel would run as formulas.
- **Imported files are checked before they drive a write.** Every row of a log given to `-Undo` is checked against the tenant: agents must be in the catalog, ids must be ids of the right kind of object, and values must be ones the tool writes. The tool records the hash of each log it writes, and a log it did not write, or one changed since, is undone only table by table with your answer, even with `-Force`. A CSV given to `-FromCsv` can only name agents in the catalog. Policy files and snapshots are read as JSON data, never run as code, and a policy's preview shows every change it would make before you confirm.
- **The token stays with Microsoft Graph.** Requests are sent only to `https://graph.microsoft.com`, a path holding a `.` or `..` segment is refused, and error messages show the service's code and message, never request headers.
- **Names cannot rewrite the screen.** Control characters and text-direction marks in names from the tenant show as `?` in the terminal. MCP server addresses are shown without user names, passwords or query values.
- **Least privilege.** Read-only modes ask for read permissions only. Write permissions are asked for once a change is confirmed. See [Permissions](README.md#permissions).
- **Every write can be previewed and undone.** See the [Safety model](README.md#safety-model).
- **Emails go to owners and sponsors, and to one copy address if you set it.** Nothing is sent unless you add `-Notify` or tick the box in the console, and the recipients show first. The copy address is kept in the console settings, so check it in the preview. The emails are plain text and leave from your own mailbox through Microsoft Graph. A name from the tenant is kept to one line, so it cannot add text of its own.

## What the tool keeps on disk

| What | Where | Contents |
| --- | --- | --- |
| Saved sign-in | `%USERPROFILE%\.mg` and `%LOCALAPPDATA%\.IdentityService` | The Microsoft Graph module's account record (no token) and its token cache, which Windows encrypts for your account. `a365.signin-method` notes whether a device code was used. |
| Run logs | `-OutFile`, and `%LOCALAPPDATA%\Agent365-Bulk-Actions\logs` for the console | Agent names and ids, and the state each had before a change, so it can be undone. With `-Notify`, also the addresses that were emailed. |
| Log record | `%LOCALAPPDATA%\Agent365-Bulk-Actions\written-logs.json` | The SHA-256 hash of each log the tool wrote, so `-Undo` can tell them from logs written elsewhere or changed since. |
| Update check | `%LOCALAPPDATA%\Agent365-Bulk-Actions\update-check.json` | When the check ran and the file ids compared. |
| Console settings | `%LOCALAPPDATA%\Agent365-Bulk-Actions\settings.json` | The light or dark mode you chose, and the address that gets a copy of the emails to owners and sponsors. |
| Exports | Where you save them | What you exported. |

Treat run logs and exports as confidential: they describe your tenant's agents. To remove the saved sign-in, run `Disconnect-MgGraph`, which signs out and clears the module's token cache.

## Network use

The tool connects to Microsoft Entra sign-in and `https://graph.microsoft.com` for all tenant data. Once a day it reads the file list of this repository from `https://api.github.com` to say whether your copy is the latest; it sends nothing about you or your tenant, and it never downloads or runs code. Set the environment variable `A365_BULK_ACTIONS_NO_UPDATE_CHECK` to `1` to turn the check off. The first run installs `Microsoft.Graph.Authentication` from the PowerShell Gallery if it is missing. Nothing else is contacted, and the tool sends no telemetry.

## Running it safely

- Download the tool only from this repository, and run it from a folder of its own.
- `Start-Console.cmd` unblocks the tool's script only and runs PowerShell from the system path, never from the tool's folder.
- Run it with an account that has only the roles the modes you use need, and sign out of it when you finish.
