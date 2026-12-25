# Changelog

What changed in Agent365-Bulk-Actions, newest first. This page is for reference only. There is one version of the tool, the `main` branch, and the [download link](https://github.com/AkramMSFT/Agent365-Bulk-Actions/archive/refs/heads/main.zip) always gives you that version.

Each entry is dated by the day the change reached `main`. Its changes are grouped under **New features**, **Changes** and **Bug fixes**.

## 2026-12-25

### New features

- **Always copy a fixed address on the emails to owners and sponsors.** `-NotifyCopy`, or **Always copy this address** in the console's confirmation, copies every email to one address, such as a security team's mailbox, and tells it about the agents that have nobody to email. The console keeps the address, and `-Notify` uses it too.

### Changes

- **A warning before a local agent block that may not work.** Defender does not quarantine files signed by a trusted publisher or files it has no hash of, and quarantines on Windows only. **Block on this device...** and `-BlockLocalAgent` now check for all three and say so before you confirm.

### Bug fixes

- **The guide said Microsoft's own block does not cover Claude, ChatGPT Desktop or GitHub Copilot CLI.** It now does, some of them by their launcher only. The guide lists what it covers and what it needs.

## 2026-12-24

### New features

- **Risk level.** All agents, **Details...**, `-RiskIndicators`, `-Detail` and `-Inventory` show the risk level Defender gives each agent, its three parts (exposure, blast radius and runtime), and Defender's recommendations. You can filter by High or by Medium or higher, a card on Home counts those agents, and Hunting has the query as **Agent risk levels**.
- **Requests.** A new console page, **Agents > Requests**, and `-PendingRequests` list the agents waiting for an administrator. **Approve...** or `-ApproveRequest` applies a policy template and the audience you choose; **Reject...** or `-RejectRequest` declines a request to publish or update. Neither can be undone from the tool.
- **Policy templates.** `-PolicyTemplates` lists the templates of the tenant, and with `-Template` the policies in one. Read-only.
- **Email the owners and sponsors.** `-Notify`, or **Email the owners and sponsors** in the console's confirmation, tells the owners and sponsors of the agents a run blocked or unblocked, from your own mailbox. Each person gets one email with their agents, the reason (`-NotifyReason`) and who to contact (`-NotifyContact`). It is off unless you ask for it, the recipients show before you confirm, and the log records who was told.
- **Confirm an agent as safe.** `-DismissRisk` with `-ConfirmSafe`, or **Entra risk > Confirm as safe...**, tells Entra ID Protection that a detection was wrong, instead of only dismissing the risk.
- **Skills, MCP servers and tools inside an agent's package.** The details of an agent, now under **Tools and skills**, showed only what Defender lists, which leaves out what the agent's own package holds. They now show both. `-Inventory` has the new columns `PackageHolds` and, with `-Deep`, `PackageSkills` and `PackageMcpServers`; the *Tools* filter can find agents with skills.
- **Tools an agent called.** **Read tools called** in the details, `-Detail` and `-Inventory -Deep` (`ToolsCalled`) show the tools an agent called in the last 30 days and point out names it does not declare.
- **Who used an agent.** The Usage tab and `-Detail` list the users of an agent with their runs in the last 30 and 7 days.
- **Tags** from the admin center show in the details, in a column, in the inventory and in the search. They cannot be changed here.
- **More local AI tools recognised** on Shadow AI, among them Antigravity, Devin, Goose, Grok, Hermes, Kiro, OpenCode, Qwen, Trae and ZeroClaw.
- **Plugins, skills and MCP servers.** A new console page, **Agents > Plugins and skills**, and `-CatalogTools` list every plugin, skill and MCP server package in the catalog: its publisher, whether it is blocked, whether it holds an agent, and the skills and MCP servers inside it. Packages that hold a Copilot agent can be blocked and unblocked there. The API refuses to block any other package, so for those the page says where to do it: the Microsoft 365 admin center, or the Tools page for an MCP server and chosen agents.
- **Skills and plugins of local agents.** The same page, `-CatalogTools -OnDevices` and the details on Shadow AI show the skills and plugins found on Defender-onboarded devices. Defender keeps no inventory of them, so they come from the files written to the folders where AI tools keep them. A skill made of text only does not show, and a listed one was found on the device, not necessarily used.
- **MCP servers of local agents, and whether they are in the registry.** The same page and `-CatalogTools -OnDevices` list the MCP servers each local agent is set up with: the agent, the device, the address or command, and when it was last seen. A remote server is compared with the registry by address, so one that only shares the name of a registered server is pointed out.
- **Dark mode.** The console follows the Windows light or dark app setting, and the button beside **Refresh catalog** offers **Light**, **Dark** and **Use Windows setting**. A choice applies at once, without reading anything again, and is kept for the next time.

### Changes

- **The Risk indicator columns box is now Risk columns**, and the *Indicators* filter is now *Risk level*. The Home card counts agents at Medium or High risk instead of agents with any indicator.
- **`-Inventory -Deep` says how long it can take** before it starts reading a large catalog.
- **A name that `-Block` cannot find is explained.** The message now says that a plugin, skill or MCP server without a Copilot agent is listed by `-CatalogTools` and blocked in the admin center.
- **A clearer console.** The console, its pages and its dialogs now share one look: one set of colours, buttons, lists and tables, with rounded cards that separate each part of a page. The top bar shows the account and the tenant apart, and Home cards carry an icon.
- **Pages share one layout.** Each page has the name it has in the navigation, a line on what it is for, and its findings in a highlighted summary. Controls sit in a toolbar above the table, the details of the highlighted row sit in their own titled pane, and the notes under a page are shorter and lighter so the buttons stand out.
- **All agents is easier to scan.** The filters sit in a panel with a label above each list and a **Reset filters** link, the actions moved to a command bar at the top of the table, grouped by what they do, and the Risk column shows a coloured tag. Each filter list starts at **No filter**.
- **Search boxes say what they are for**, and long tooltips wrap.
- **An empty page says when ticked agents limit it.** With agents ticked on All agents, Tools, Alerts and Policy hits cover only those. When nothing is left to show, the page now says so and how to see every agent, instead of only that nothing matches.
- **A greyed-out button says why.** Its tooltip now shows while it is disabled. On Shadow AI, the details of the highlighted tool also say whether **Block on this device...** can block it, and if not, why: a tool Microsoft protects, a local MCP server that is not a program of its own, or no program file seen in the period.
- **The confirmation button starts with a capital**, for example **Block 3 agents**.
- **An undo from a log the tool did not write asks before every change.** The tool now records each log it writes. `-Undo` with any other log, or with one changed since, warns, shows each table and asks before each change, even with `-Force`. Where nobody can answer, as in a scheduled task, it changes nothing. Logs written before this change count as not written by the tool.
- **Undo previews name things as the tenant does.** The tables shown before an undo name the holder of an MCP permission, the agent identity of an MCP block, the sponsor or owner to remove and the block rule to delete as Entra and Defender do, not as the log does. Restoring an owner shows who becomes the owner again, and restoring access shows how many users and groups get it back.
- **Policy previews show the whole change.** `-Policy` shows whether a block also disables the agent identity, who a restriction allows, and each agent's new owner, before you confirm.
- **Names cannot rewrite the screen.** Control characters and text-direction marks in agent, tool and server names show as `?` in the terminal, so a name built from them cannot hide or change rows of the table shown before a change.
- **Requests go to Microsoft Graph only.** The tool refuses a request to any other address, or with a `.` or `..` segment in its path, so the sign-in token cannot be sent elsewhere and an id cannot point a change at another endpoint. Catalog ids are checked before they go into an address.
- **MCP server addresses hide their keys.** A user name, password or query value in a remote MCP server's address shows as `***`.
- **`Start-Console.cmd` unblocks only the tool's script**, not every file in its folder.
- **A security policy.** [SECURITY.md](SECURITY.md) explains how to report a vulnerability privately, what the tool keeps on disk and what it connects to.

### Bug fixes

- **The guide said the risk level cannot be read.** Defender now holds it in Advanced Hunting, so the tool reads it.
- **The guide said Defender alerts do not change the risk Entra holds for an agent.** They do now, so a Conditional Access policy on agent risk can act on them.
- **Agents Entra lists as at risk with no risk level were counted as risky.** Entra now also returns such records. The Conditional Access check counts only agents that have a level.
- **A `-WhatIf` preview started with a line about the tool's own sign-in file** when the sign-in used a device code. It now lists only what would change in the tenant.
- **MCP servers of local agents were missed.** The tool read only Defender's latest record of each agent. A server that an earlier record had, or one of an agent removed since, did not show. It now reads every record in the period and says when a server was last seen.
- **MCP servers of local agents had no name on Shadow AI.** Defender returns each one as text, which the tool did not read, so the name and command were empty and the risk rule for a server fetched by `npx` or `uvx` at every start did not apply to them. Both work now, so a tool may show a higher risk than before.
- **`Start-Console.cmd` could start a program placed in its folder.** A file named `pwsh` or `where` next to it ran instead of the real program. It now runs programs from the system path only.
- **A local AI agent block on macOS or Linux could match a whole folder tree.** In a path with forward slashes, a version folder matched every file below it, such as all of a Node.js install. It now matches that one folder, and the system folders of macOS and Linux are never included.
- **The live Conditional Access test's cleanup acted on anything named like the test.** It dismissed the risk of, and deleted, every object whose name started with the test's name. It now removes what the run made, lists anything else with that name and removes it only once you confirm, and dismisses risk only on its own agent. It also needs `-TenantId` and asks before it creates anything.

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
