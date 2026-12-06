# Changelog

What changed in Agent365-Bulk-Actions, newest first. This page is for reference only. There is one version of the tool, the `main` branch, and the [download link](https://github.com/AkramMSFT/Agent365-Bulk-Actions/archive/refs/heads/main.zip) always gives you that version.

Each entry is dated by the day the change reached `main`. Its changes are grouped under **New features**, **Changes** and **Bug fixes**.

## 2026-12-06

### Changes

- **Local AI agent blocks use the v1.0 API.** `-BlockLocalAgent` and `-UnblockLocalAgent` now call the generally available custom detection rules API instead of beta. Blocks made earlier still show and can still be removed, because both versions share the same rules.
- **Google Vertex AI agents** are named as such in the Platform column.
- **Catalog records in the documented form are read correctly.** Microsoft now documents an `owners` list and the kinds `microsoft`, `external` and `custom`. The tool reads these the same way as the `ownerId` and `firstParty`, `thirdParty`, `lob` and `shared` values the service still sends.
- **Agent identities are read 100 per page**, the most the list returns.

### Bug fixes

- **Insider Risk alerts were missing from `-AgentPolicyHits`.** The alerts API returns that source only when a request asks for newer values, and the tool did not ask. It does now, and it also recognizes an Insider Risk alert by its detection source.
- **Tool calls through the Agent 365 gateway or reported by an MCP server were not counted everywhere.** Calls from all three routes (the agent SDK, the gateway and the MCP server) are now counted in MCP access (with a new *MCP server* route), `-Stale -By activity` and the hunting library. Before, an agent that called tools only through the gateway could look idle.

## 2026-11-11

### New features

- **Risk indicators (`-RiskIndicators`).** Defender's risk indicators for each agent, such as *Active threat* or *Weak instructions*, read from the exposure graph. They appear with Entra ID Protection's risk detections for agents from the last 90 days. Both are also shown on the **Risk** tab of **Details...**, in `-Detail`, in an `-Inventory` column and as a query on the console's Hunting page.
- **Risk on All agents and Home.** The console's All agents page has *Risk indicators* and *Entra risk* columns and an *Indicators* filter. Home has an **Agents with risk indicators** card. Hovering a cut-off cell shows its full text.

### Bug fixes

- **Alerts on agents built in Microsoft 365 Copilot reached no agent.** Defender names these agents `Default-<tenant id>_<manifest id>`, and that name is now matched to the catalog entry.
- **An agent's details showed fewer alerts than the Alerts page.** Signals recorded under different ids of one agent are now added together.
- **Some alerts near the start of the period were left out east of UTC.** Advanced Hunting times are now converted from UTC.
- **CSV exports printed a warning on PowerShell 7.7.** That warning no longer appears.

## 2026-11-02

### New features

- **Respond to a compromised agent.** `-ConfirmCompromised` and `-DismissRisk` set an agent identity's risk in Entra ID Protection.
- **Revoke sessions.** `-RevokeSessions` ends the sessions of an agent's user accounts when used with `-Block`, `-BlockMcp` or `-ConfirmCompromised`.
- **Endpoint AI (`-EndpointAi`).** Lists local AI agents and shadow AI on devices onboarded to Defender. `-BlockLocalAgent` blocks one tool on one device with a Defender custom detection rule, and `-UnblockLocalAgent` removes the block.
- **Conditional Access check (`-CheckConditionalAccess`).** Shows which policies protect each agent, with one verdict for each way the agent signs in. Each verdict is backed by Entra's What If evaluator and real sign-ins. The check also lists tenant-wide findings and each agent's type (Copilot Studio, Foundry, Custom or own user account). `-AllAgents` covers the whole catalog.
- **Agent users (`-AgentUsers`).** Shows who interacts with which agent over 7, 14 or 30 days, and their Agent 365 or E7 license.
- **Purview policy hits (`-AgentPolicyHits`).** Shows which DLP and Insider Risk policies fired on which agents, and what they did.
- **MCP access (`-McpAccess`).** Shows which MCP servers each agent may reach, has set up and calls.
- **Per-agent MCP blocks.** `-BlockMcp` and `-UnblockMcp` block one agent's MCP servers through Conditional Access, starting in report-only mode. With `-Via Permission` they work through Entra permissions instead: removing a server, granting one or allowing only a chosen set. Every change is logged and can be undone.
- **Sign-in options.** The tool can sign in with a device code, reuses a saved session, and accepts `-ClientId` to sign in through your own app registration.
- **Console redesign.** Navigation follows the Agent 365 portal (Home, Agents, Users and Security). The console adds 18 built-in hunting queries, AI activity from the Purview audit log for each agent, and a filter on every column of All agents.
- **Easier start.** `Start-Console.cmd` unblocks a downloaded copy and opens the console. The tool says when a copy is not the latest version.
- **Graph API watch.** `tools/Watch-GraphApi.ps1` and a weekly workflow check every Graph endpoint the tool calls against Microsoft's published API and changelog.

### Changes

- **Least privilege.** Read-only modes request read permissions only. Write permissions are requested only after a change is confirmed.
- **Safer undo.** `-Undo` checks every row of a log before it writes anything, so an edited log cannot widen an undo.
- **Safer CSV exports.** Exported cells that Excel would run as formulas are neutralized.
- **Faster console.** Pages reuse data already read when the ticked agents change, which takes under 0.1 seconds instead of up to 25. Hunting results are kept for ten minutes, so filters and policy rules share one run.
- **Lighter reads.** AI activity and Endpoint AI read with fewer and smaller queries.

### Bug fixes

- **Permissions inherited from a blueprint were missing** from the console's permission filter and from `-WithPermissions`.
- **`-BlockMcp` had no effect on agent user accounts.** It listed them under Users, where Entra does not apply a policy to them. It now targets them as agents and corrects an older policy the next time it changes it.
- **Sign-in through the `common` address failed** with AADSTS70011.
- **A failed or cancelled sign-in deleted the saved session.**
- **`-Undo` failed on a log with no MCP block rows.**
- **`-WhatIf` printed the Graph module's import messages.**

## 2026-10-05

### New features

- **Safety for every write.** `-WhatIf`, one confirmation per batch (`-Force` skips it), a result log for each agent (`-OutFile`), and `-Undo` to reverse a log.
- **Containment and clean-up.** `-FromCsv`, `-DisableIdentity`, `-Impact` and `-DeleteCandidates`.
- **Ownership and accountability.** `-Ownerless` and `-Reassign` handle catalog owners. `-Accountability` and `-AddSponsor` add a sponsor or owner to Entra agent identities that have none.
- **Access scope.** `-Restrict` sets who can use an agent: nobody, the owner only, named users and groups, or everyone.
- **AI activity (`-AiActivity`).** Reads the Purview audit log and flags jailbreak attempts, indirect prompt injection, runtime protection blocks and access to labelled files.
- **Inventory and change tracking.** `-Detail`, `-Inventory`, `-Snapshot` and `-CompareTo`.
- **Policy file.** `-Policy` and `-Apply` run rules such as block stale agents or reassign ownerless ones.
- **Graphical console (`-Gui`).** A desktop window with search and combined filters, where you can block, unblock and undo, assign owners, restrict access and add sponsors.

### Bug fixes

- **Telemetry and alerts are matched to agents by id.** Before, they were matched by display name.
- **`-Stale -By activity` always reads the full 30 days.**
- **Copilot Studio agents were reported as idle.** Their interactions are now counted as activity.
- **`-AgentsOnly` returned packages that are not agents**, because the service ignores that filter. The tool now applies the filter itself.
- **A single selected item could be sent incorrectly** in request bodies, group lookups and filters.

## 2026-07-07

### New features

- **Risky agents (`-Risky`).** Lists agents with Defender AI security alerts, with severity, a `-MinSeverity` filter and the reasons for each alert, and can block them.

## 2026-07-06

### New features

- **First release.** List the agents in the organization catalog, block and unblock them by name or id, pick them from a list, and find and block stale agents by inactivity or manifest age. Every change can be previewed first.
