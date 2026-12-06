<#
.SYNOPSIS
  Bulk-manage Agent 365 (Copilot) catalog packages and their Entra agent identities: list, inspect, block and
  unblock (including stale or risky agents), restrict who can use an agent, repair ownership and accountability,
  review risky AI activity, apply policy files, take snapshots, and use a graphical console.

.DESCRIPTION
  Calls Microsoft Graph:
    GET   /v1.0/copilot/admin/catalog/packages                 list and details
    PATCH /v1.0/copilot/admin/catalog/packages/{id}            who can use the agent
    POST  /beta/copilot/admin/catalog/packages/{id}/block      block (and /unblock)
    POST  /beta/copilot/admin/catalog/packages/{id}/reassign   change the owner
    POST  /beta/identityProtection/riskyAgents/confirmCompromised   mark an agent identity compromised (and /dismiss)
    POST  /v1.0/security/rules/detectionRules                  block a local AI agent on one device (Defender custom detection rule)
    GET   /beta/identity/conditionalAccess/policies            which Conditional Access policies apply to an agent
    POST  /beta/identity/conditionalAccess/evaluate            Entra's What If evaluator: would a policy block this agent on this resource?
    GET   /beta/auditLogs/signIns                              the policy behind each agent sign-in (needs AuditLog.Read.All)
    GET   /v1.0/auditLogs/directoryAudits                      when Conditional Access policies changed, and who changed them
    POST  /beta/identity/conditionalAccess/policies            block an MCP server for chosen agents (and PATCH, DELETE)
    PATCH /v1.0/oauth2PermissionGrants/{id}                    remove or add an agent's MCP scope (and POST, DELETE)
    PATCH /v1.0/applications/{id}/microsoft.graph.agentIdentityBlueprint/inheritablePermissions/{appId}
                                                               stop or resume passing an MCP scope to a blueprint's agent identities
    POST  /v1.0/users/{id}/revokeSignInSessions                end the sessions of an agent's user account
  plus Defender Advanced Hunting (/security/runHuntingQuery), Entra agent identities, owners, sponsors and
  permissions, and the Purview audit search (/security/auditLog/queries).

  Writes are delegated-only (no app-only permission exists), so the script signs in an interactive administrator
  and requests only the permissions the chosen mode needs. Requires an Agent 365 license. Block, unblock, reassign and the Entra agent-identity calls use /beta, which is not for production.
  Every write previews first, asks once (-Force skips the question) and can write a log (-OutFile) that -Undo reverses.

.PARAMETER TenantId
  Optional. Target a specific tenant (GUID or domain). If omitted, sign-in uses your account's home tenant.

.PARAMETER ClientId
  Optional. The application (client) id of your own Entra app registration, used to sign in instead of the shared Microsoft Graph
  Command Line Tools app, so tokens carry only the permissions granted to that app. Needs -TenantId. The environment variables
  A365_BULK_ACTIONS_CLIENT_ID and A365_BULK_ACTIONS_TENANT_ID set both for every run.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -SignIn
  Sign in once from a terminal with every permission the tool can use. Later runs, scheduled ones included, reuse the saved session without a prompt.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -List -AgentsOnly
  List agents (supportedHosts contains Copilot) with their blocked state.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Block "Contoso HR Agent","Northwind Sales Agent" -WhatIf
  Preview a block by display name or package id (P_ or T_). Remove -WhatIf to apply; -Undo <log> reverses it.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Select -AgentsOnly
  Pick agents from a grid (or numbered menu) and block them.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Stale -StaleDays 14 -Action list
  Preview agents idle for 14 days. -By modified uses manifest age instead of telemetry; -Pick chooses which to block.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Risky -MinSeverity High -Action list
  Preview agents with Defender AI-security alerts or detections, worst first.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Ownerless
  Propose owners for shared agents whose owner is missing (add -Action reassign to apply).

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Accountability -Action assign
  Add a sponsor to Entra agent identities that have none, proposed from the owner chain.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Restrict "Contoso HR Agent" -AvailableTo Some -OwnerOnly
  Make an agent available to its owner only (a softer step than blocking; -Undo restores the old scope).

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -ConfirmCompromised "Contoso HR Agent"
  Confirm the agent's Entra identity as compromised (risk level High). -Undo <log> or -DismissRisk clears it.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -CheckConditionalAccess
  For every risky agent (Defender or Entra), show what really stops it: per way it signs in, from Entra's What If evaluator and its real sign-ins. Add -ForAgent <name> for chosen agents,
  or -AllAgents for every agent in the catalog, summarised by the policies that cover them.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -AgentUsers -UserDays 14
  Which users interacted with which agent in the last 7, 14 or 30 days, and whether each has an Agent 365 or E7 license. -Unlicensed lists only users without one; -ForAgent <name> limits it to chosen agents.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -AgentPolicyHits -HitDays 14
  Which DLP rules matched and which DLP or Insider Risk alerts were raised on which agent in the last 7, 14 or 30 days. -ForAgent <name> limits it; -IncludeUnattributed also lists hits that name only a person.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -McpAccess -McpDays 14
  Which agent may reach, sets up and calls which MCP server, and whether Conditional Access blocks it. -Unused lists only permissions with no call in the period.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -BlockMcp "Mail" -ForAgent "Java Demo Agent" -ReportOnly
  Block one MCP server for chosen agents with a Conditional Access policy, in report-only mode first. -UnblockMcp or -Undo <log> removes it.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -BlockMcp All -ExceptMcp "Mail","Calendar" -ForAgent "Contoso HR Agent" -Via Permission -WhatIf
  Allow only Mail and Calendar: remove the agent's other MCP permissions in Entra, each through the narrowest grant. -UnblockMcp <server> -Via Permission grants one.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Block "Contoso HR Agent" -RevokeSessions
  Block the agent and end the sessions of its user accounts, so the block applies at once. -RevokeSessions works the same with -BlockMcp and -ConfirmCompromised.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -BlockLocalAgent "Ollama" -ForDevice "lab-pc-01"
  Have Defender stop and quarantine a local AI agent on one device. -UnblockLocalAgent or -Undo <log> removes the rule.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -EndpointAi -RiskyOnly
  Local AI agents and shadow AI found on Defender-onboarded devices, with their telemetry and risk. -ForDevice <name> shows the evidence.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -AiActivity -AiDays 7 -RiskyOnly
  Agents with risky AI activity in the Purview audit log; add -ForAgent <name> for the individual events.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Policy .\policy.example.json
  Show what a policy file would do. Add -Apply to run it.

.EXAMPLE
  .\Agent365-Bulk-Actions.ps1 -Inventory -OutFile .\inventory.csv
  One row per agent with kind, platform, owner, tools, MCP servers and sharing.

.EXAMPLE
  pwsh -STA -File .\Agent365-Bulk-Actions.ps1 -Gui
  Open the graphical console (Windows).

.NOTES
  Where no sign-in window can be shown, the tool falls back to a device code by itself; add -DeviceCode to use one from the start. Advanced Hunting keeps about 30 days, so -By activity can
  prove inactivity for at most 30 days; -StaleDays of 30 or more with -By activity means "no activity in the
  last 30 days". See the repository README for every mode, permission and parameter, and LICENSE for terms.
#>
[CmdletBinding(DefaultParameterSetName = 'List', SupportsShouldProcess)]
param(
    [Parameter(ParameterSetName = 'List')]
    [switch]$List,

    [Parameter(ParameterSetName = 'List')]
    [switch]$RiskIndicators,                  # Defender's posture risk indicators per agent: active threat, weak instructions, privileged access...

    [Parameter(ParameterSetName = 'Block', Mandatory, Position = 0)]
    [string[]]$Block,                         # one or more P_ or T_ ids, or display names

    [Parameter(ParameterSetName = 'Unblock', Mandatory, Position = 0)]
    [string[]]$Unblock,                       # one or more P_ or T_ ids, or display names

    [Parameter(ParameterSetName = 'Select', Mandatory)]
    [switch]$Select,                          # interactive multi-select picker

    [Parameter(ParameterSetName = 'Undo', Mandatory)]
    [string]$Undo,                            # reverse a previous run using its -OutFile log (.csv or .json)

    [Parameter(ParameterSetName = 'FromCsv', Mandatory)]
    [string]$FromCsv,                         # CSV with an Id and/or DisplayName column; apply -Action to every row

    [Parameter(ParameterSetName = 'Ownerless', Mandatory)]
    [switch]$Ownerless,                      # find shared agents whose owner is missing or gone and propose a replacement

    [Parameter(ParameterSetName = 'Reassign', Mandatory)]
    [string[]]$Reassign,                     # manual assignment: agents (names or ids) to give to -To

    [Parameter(ParameterSetName = 'Reassign', Mandatory)]
    [Parameter(ParameterSetName = 'AddSponsor', Mandatory)]
    [string]$To,                             # UPN or object id of the new owner

    [Parameter(ParameterSetName = 'Detail', Mandatory)]
    [string]$Detail,                         # full picture of one agent (name or id): sharing, tools, MCP, permissions, identity, usage

    [Parameter(ParameterSetName = 'Inventory', Mandatory)]
    [switch]$Inventory,                      # one row per agent with kind, owner, tools, MCP servers, sharing (use -OutFile for csv/json)

    [Parameter(ParameterSetName = 'Inventory')]
    [switch]$Deep,                           # inventory: also read usage and availability per agent (one call each)

    [Parameter(ParameterSetName = 'Inventory')]
    [switch]$WithPermissions,                # inventory: also list each agent identity's Entra permissions

    [Parameter(ParameterSetName = 'AiActivity', Mandatory)]
    [switch]$AiActivity,                    # risky AI activity per agent from the Purview audit log (what DSPM's AI activities tab is built on)

    [Parameter(ParameterSetName = 'AiActivity')]
    [Parameter(ParameterSetName = 'CaCheck')]
    [Parameter(ParameterSetName = 'AgentUsers')]
    [Parameter(ParameterSetName = 'PolicyHits')]
    [Parameter(ParameterSetName = 'McpAccess')]
    [Parameter(ParameterSetName = 'BlockMcp', Mandatory)]
    [Parameter(ParameterSetName = 'UnblockMcp', Mandatory)]
    [string[]]$ForAgent,                    # AI activity: show the individual events of these agents. Conditional Access check: check these agents (names or ids) instead of every risky one. Agent users, policy hits, MCP access: only these agents. BlockMcp, UnblockMcp: the agents to change

    [Parameter(ParameterSetName = 'AiActivity')]
    [ValidateRange(1, 180)]
    [int]$AiDays = 30,                      # AI activity: how many days back to read

    [Parameter(ParameterSetName = 'AiActivity')]
    [Parameter(ParameterSetName = 'EndpointAi')]
    [switch]$RiskyOnly,                     # AI activity: only events with a risk signal. Endpoint AI: only high and medium risk

    [Parameter(ParameterSetName = 'Restrict', Mandatory)]
    [string[]]$Restrict,                     # agents (names or ids) whose availability to narrow or reopen

    [Parameter(ParameterSetName = 'Restrict')]
    [ValidateSet('None', 'Some', 'All')]
    [string]$AvailableTo = 'None',           # Restrict: who the agents stay available to

    [Parameter(ParameterSetName = 'Restrict')]
    [string[]]$AllowUsers,                   # Restrict -AvailableTo Some: users (UPN or id)

    [Parameter(ParameterSetName = 'Restrict')]
    [string[]]$AllowGroups,                  # Restrict -AvailableTo Some: groups (name or id)

    [Parameter(ParameterSetName = 'Restrict')]
    [switch]$OwnerOnly,                      # Restrict: keep each agent available to its own owner and nobody else

    [Parameter(ParameterSetName = 'Restrict')]
    [switch]$IncludeDeployment,              # Restrict: also change who the agent is deployed to

    [Parameter(ParameterSetName = 'Accountability', Mandatory)]
    [switch]$Accountability,                 # agents whose Entra identity has no sponsor (and, with -IncludeOwners, no owner); -Action assign fills them in

    [Parameter(ParameterSetName = 'Accountability')]
    [switch]$IncludeOwners,                  # Accountability: also look for identities with no owner

    [Parameter(ParameterSetName = 'AddSponsor', Mandatory)]
    [string[]]$AddSponsor,                   # manual: add -To as sponsor of these agents' Entra identities

    [Parameter(ParameterSetName = 'AddSponsor')]
    [switch]$AsOwner,                        # AddSponsor: add -To as owner instead of sponsor

    [Parameter(ParameterSetName = 'Compromise', Mandatory)]
    [string[]]$ConfirmCompromised,           # confirm these agents' Entra identities as compromised (Entra ID Protection sets the risk level to High)

    [Parameter(ParameterSetName = 'DismissRisk', Mandatory)]
    [string[]]$DismissRisk,                  # dismiss the Entra ID Protection risk of these agents' identities

    [Parameter(ParameterSetName = 'Compromise')]
    [Parameter(ParameterSetName = 'DismissRisk')]
    [ValidateRange(0, 900)][int]$WaitSeconds = 240,   # Compromise, DismissRisk: seconds to wait for Entra to show the new state (0 = do not wait)

    [Parameter(ParameterSetName = 'Policy', Mandatory)]
    [string]$Policy,                         # path to a JSON policy file; prints the plan (no changes without -Apply)

    [Parameter(ParameterSetName = 'Policy')]
    [switch]$Apply,                          # run the policy plan

    [Parameter(ParameterSetName = 'Snapshot', Mandatory)]
    [string]$Snapshot,                       # save the inventory to this JSON file

    [Parameter(ParameterSetName = 'Snapshot')]
    [string]$CompareTo,                      # earlier snapshot to compare with (new, removed, blocked, owner, version changes)

    [Parameter(ParameterSetName = 'DeleteCandidates', Mandatory)]
    [switch]$DeleteCandidates,               # list blocked agents that have stayed blocked long enough to delete

    [Parameter(ParameterSetName = 'DeleteCandidates')]
    [ValidateRange(0, 3650)]
    [int]$MinDaysBlocked = 30,                # delete-candidate threshold

    [Parameter(ParameterSetName = 'DeleteCandidates')]
    [string[]]$History,                       # extra -OutFile logs or folders that record when agents were blocked

    [Parameter(ParameterSetName = 'DeleteCandidates')]
    [switch]$IncludeUnknown,                  # also list blocked agents whose block date cannot be determined

    [Parameter(ParameterSetName = 'Gui', Mandatory)]
    [switch]$Gui,                             # open the graphical console

    [Parameter(ParameterSetName = 'Stale', Mandatory)]
    [switch]$Stale,                           # act on agents stale > StaleDays

    [Parameter(ParameterSetName = 'Stale', Mandatory)]
    [ValidateRange(1, 3650)]
    [int]$StaleDays,                          # 30 / 60 / 90 are the usual presets

    [Parameter(ParameterSetName = 'Stale')]
    [ValidateSet('activity', 'modified')]
    [string]$By = 'activity',                 # activity = no usage telemetry; modified = manifest age

    [Parameter(ParameterSetName = 'Stale')]
    [Parameter(ParameterSetName = 'Risky')]
    [string]$HuntingQuery,                    # optional KQL override. Stale: return Key,LastActivity.
                                              # Risky: return Key, AlertCount, DetectionCount, Severity, LastAlert, Reasons, Categories

    [Parameter(ParameterSetName = 'Stale')]
    [switch]$IncludeNeverSeen,                # activity mode: ALSO treat agents with zero telemetry as
                                              # stale (default = only agents that HAVE reported, but idle)

    [Parameter(ParameterSetName = 'Risky', Mandatory)]
    [switch]$Risky,                           # act on agents with Defender AI-security alerts

    [Parameter(ParameterSetName = 'Risky')]
    [ValidateRange(1, 3650)]
    [int]$RiskDays = 30,                       # alert lookback window (Advanced Hunting retains ~30 days)

    [Parameter(ParameterSetName = 'Risky')]
    [ValidateRange(1, 10000)]
    [int]$MinAlerts = 1,                       # minimum alert count for an agent to count as risky

    [Parameter(ParameterSetName = 'Risky')]
    [ValidateSet('Both', 'Alerts', 'Detections')]
    [string]$RiskSource = 'Both',             # Alerts = Security for AI alerts; Detections = BehaviorInfo detections that raised no alert

    [Parameter(ParameterSetName = 'Risky')]
    [Parameter(ParameterSetName = 'CaCheck')]
    [ValidateSet('Informational', 'Low', 'Medium', 'High')]
    [string]$MinSeverity = 'Informational',    # only act on agents at/above this alert severity

    [Parameter(ParameterSetName = 'Select')]
    [Parameter(ParameterSetName = 'Stale')]
    [Parameter(ParameterSetName = 'Risky')]
    [Parameter(ParameterSetName = 'FromCsv')]
    [Parameter(ParameterSetName = 'Ownerless')]
    [Parameter(ParameterSetName = 'Accountability')]
    [ValidateSet('block', 'unblock', 'list', 'reassign', 'assign')]
    [string]$Action = 'block',                # what to do with the matched set ('list' = preview only)

    [Parameter(ParameterSetName = 'List')]
    [Parameter(ParameterSetName = 'Select')]
    [Parameter(ParameterSetName = 'Stale')]
    [Parameter(ParameterSetName = 'Risky')]
    [Parameter(ParameterSetName = 'Inventory')]
    [Parameter(ParameterSetName = 'CaCheck')]
    [switch]$AgentsOnly,                       # filter supportedHosts eq 'Copilot'

    [switch]$Force,                           # skip the "proceed?" confirmation for any write

    [switch]$DisableIdentity,                 # make sure the agent's Entra identity ends up disabled on block (enabled on unblock); read back after the call and set only if the platform did not change it

    [switch]$Impact,                          # show active users, sessions and last use for each target before acting

    [string]$OutFile,                         # write a per-agent result log (.csv or .json)

    [Parameter(ParameterSetName = 'Stale')]
    [Parameter(ParameterSetName = 'Risky')]
    [switch]$Pick,                            # choose WHICH stale/risky agents to act on via the picker

    [Parameter(ParameterSetName = 'EndpointAi', Mandatory)]
    [switch]$EndpointAi,                    # local AI agents and shadow AI on devices onboarded to Defender for Endpoint, with telemetry and risk

    [Parameter(ParameterSetName = 'EndpointAi')]
    [Parameter(ParameterSetName = 'BlockLocalAgent')]
    [ValidateRange(1, 30)]
    [int]$EndpointDays = 30,                # Endpoint AI: days of endpoint telemetry to read (Defender keeps about 30)

    [Parameter(ParameterSetName = 'EndpointAi')]
    [Parameter(ParameterSetName = 'BlockLocalAgent', Mandatory)]
    [Parameter(ParameterSetName = 'UnblockLocalAgent', Mandatory)]
    [string[]]$ForDevice,                   # Endpoint AI: show the full evidence for the tools on these devices. Block and unblock: the devices to act on (names, wildcards allowed)

    [Parameter(ParameterSetName = 'EndpointAi')]
    [string[]]$Sanctioned,                  # Endpoint AI: tool or vendor names you have approved (substring match); everything else shows as Unsanctioned

    [Parameter(ParameterSetName = 'CaCheck', Mandatory)]
    [switch]$CheckConditionalAccess,        # does a Conditional Access policy block each risky agent at High agent risk? (Defender-risky and Entra-risky agents, or -ForAgent, or -AllAgents)

    [Parameter(ParameterSetName = 'CaCheck')]
    [switch]$AllAgents,                     # Conditional Access check: every agent in the catalog, not only the risky ones

    [Parameter(ParameterSetName = 'AgentUsers', Mandatory)]
    [switch]$AgentUsers,                    # which users interacted with which agent, and whether each has an Agent 365 or E7 license

    [Parameter(ParameterSetName = 'AgentUsers')]
    [ValidateSet(7, 14, 30)]
    [int]$UserDays = 30,                    # agent users: the period in days (Defender keeps about 30)

    [Parameter(ParameterSetName = 'AgentUsers')]
    [switch]$Unlicensed,                    # agent users: only users who have neither an Agent 365 nor an E7 license

    [Parameter(ParameterSetName = 'PolicyHits', Mandatory)]
    [switch]$AgentPolicyHits,               # which DLP rules matched and which DLP or Insider Risk alerts were raised on which agent

    [Parameter(ParameterSetName = 'PolicyHits')]
    [ValidateSet(7, 14, 30)]
    [int]$HitDays = 30,                     # policy hits: the period in days (Defender keeps about 30)

    [Parameter(ParameterSetName = 'PolicyHits')]
    [switch]$IncludeUnattributed,           # policy hits: also list the hits that name only a person, so no agent can be named

    [Parameter(ParameterSetName = 'BlockLocalAgent', Mandatory)]
    [string[]]$BlockLocalAgent,             # have Defender stop and quarantine these local AI agents (names, wildcards allowed) on the devices in -ForDevice

    [Parameter(ParameterSetName = 'UnblockLocalAgent', Mandatory)]
    [string[]]$UnblockLocalAgent,           # remove the block rule of these local AI agents (names, wildcards allowed) on the devices in -ForDevice

    [Parameter(ParameterSetName = 'McpAccess', Mandatory)]
    [switch]$McpAccess,                     # which agent may reach, sets up and calls which MCP server, and whether Conditional Access blocks it

    [Parameter(ParameterSetName = 'McpAccess')]
    [ValidateSet(7, 14, 30)]
    [int]$McpDays = 30,                     # MCP access: the period in days for calls (Defender keeps about 30)

    [Parameter(ParameterSetName = 'McpAccess')]
    [switch]$Unused,                        # MCP access: only permissions with no call in the period

    [Parameter(ParameterSetName = 'BlockMcp', Mandatory)]
    [string[]]$BlockMcp,                    # block these MCP servers (Mail, Calendar, a BYO server, or Agent Tools for the shared permission) for the agents in -ForAgent

    [Parameter(ParameterSetName = 'UnblockMcp', Mandatory)]
    [string[]]$UnblockMcp,                  # remove this tool's block of these MCP servers for the agents in -ForAgent

    [Parameter(ParameterSetName = 'Block')]
    [Parameter(ParameterSetName = 'BlockMcp')]
    [Parameter(ParameterSetName = 'Compromise')]
    [switch]$RevokeSessions,                # Block, BlockMcp, ConfirmCompromised: also end the sessions of the agents' user accounts, so the change applies at once

    [Parameter(ParameterSetName = 'BlockMcp')]
    [switch]$ReportOnly,                    # BlockMcp: report-only mode, which blocks nothing and logs what it would have blocked (with -Via Permission, only for the Conditional Access fallback)

    [Parameter(ParameterSetName = 'BlockMcp')]
    [Parameter(ParameterSetName = 'UnblockMcp')]
    [ValidateSet('ConditionalAccess', 'Permission')]
    [string]$Via = 'ConditionalAccess',     # BlockMcp, UnblockMcp: block with Conditional Access, or remove (BlockMcp) and grant (UnblockMcp) the Entra permission itself

    [Parameter(ParameterSetName = 'BlockMcp')]
    [string[]]$ExceptMcp,                   # BlockMcp All: the MCP servers to leave allowed

    [Parameter(ParameterSetName = 'BlockMcp')]
    [switch]$IncludeSharedBlueprint,        # BlockMcp -Via Permission: remove a permission from a blueprint that other agents use too, instead of blocking this agent with Conditional Access

    [Parameter(ParameterSetName = 'BlockMcp')]
    [switch]$GrantMissing,                  # BlockMcp All -Via Permission: also grant the servers in -ExceptMcp that the agent does not hold

    [Parameter(ParameterSetName = 'BlockMcp')]
    [switch]$FromBlueprintGrant,            # BlockMcp -Via Permission: take a permission out of the blueprint's grant instead of its inheritance (needs an application administrator, not Agent ID Administrator)

    [Parameter(ParameterSetName = 'SignIn', Mandatory)]
    [switch]$SignIn,                          # sign in once from a terminal with every permission the tool can use; later runs reuse the saved session

    [string]$TenantId,                        # optional: target a specific tenant (default = home tenant)

    [string]$ClientId,                        # optional: sign in with your own app registration instead of the shared Graph PowerShell app

    [switch]$DeviceCode
)

$ErrorActionPreference = 'Stop'
# Dot-sourcing (. .\Agent365-Bulk-Actions.ps1) loads the functions only: no sign-in, no action. Used by the tests.
$script:LoadOnly = ($MyInvocation.InvocationName -eq '.')
if ($PSCmdlet.ParameterSetName -in @('Ownerless', 'Accountability') -and -not $PSBoundParameters.ContainsKey('Action')) { $Action = 'list' }
if ($Action -eq 'assign' -and $PSCmdlet.ParameterSetName -ne 'Accountability') { throw '-Action assign is only valid with -Accountability.' }
if ($Action -eq 'reassign' -and $PSCmdlet.ParameterSetName -ne 'Ownerless') { throw '-Action reassign is only valid with -Ownerless. Use -Reassign <agents> -To <user> for manual assignment.' }
if (($IncludeSharedBlueprint -or $GrantMissing -or $FromBlueprintGrant) -and $Via -ne 'Permission') { throw '-IncludeSharedBlueprint, -GrantMissing and -FromBlueprintGrant go with -Via Permission.' }
if (($ExceptMcp -or $GrantMissing) -and @($BlockMcp | ForEach-Object { $_ -split '\s*[,;]\s*' }) -notcontains 'All') { throw '-ExceptMcp and -GrantMissing go with -BlockMcp All.' }
# Reading packages and changing who can use them are on v1.0. Block, unblock and reassign exist only on beta
# (v1.0 answers "Resource not found for the segment 'block'").
$Base = 'https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages'
$BaseBeta = 'https://graph.microsoft.com/beta/copilot/admin/catalog/packages'

# Advanced Hunting keeps ~30 days, so an agent last seen before the cutoff can only be found when
# the cutoff is inside that window. At 30+ days only "no activity at all in the window" is provable.
if ($PSCmdlet.ParameterSetName -eq 'Stale' -and $By -eq 'activity' -and $StaleDays -ge 30 -and
    -not $IncludeNeverSeen -and -not $HuntingQuery) {
    throw (("-StaleDays {0} with -By activity cannot find agents that reported before: telemetry is retained ~30 days. " -f $StaleDays) +
           'Use a value below 30, add -IncludeNeverSeen to flag agents with no activity in the last 30 days, or use -By modified.')
}

# --- ensure the Graph auth module (no full SDK needed) ---
# Installs the tested version, and lets PowerShellGet ask before it trusts a repository.
if (-not $script:LoadOnly -and -not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication 2.39.0 (CurrentUser)...' -ForegroundColor Yellow
    Install-Module Microsoft.Graph.Authentication -RequiredVersion 2.39.0 -Repository PSGallery -Scope CurrentUser
}
# -WhatIf would otherwise make the module print a preview line for each type it registers. A module reads the global preference, and
# a run with pwsh -File keeps -WhatIf there, so only the global one is turned off, for the import alone.
if (-not $script:LoadOnly) {
    $keepWhatIf = $global:WhatIfPreference
    try { $global:WhatIfPreference = $false; Import-Module Microsoft.Graph.Authentication -ErrorAction Stop } finally { $global:WhatIfPreference = $keepWhatIf }
}

# Every permission the tool can use. -SignIn asks for all of them once, so no later mode has to prompt.
$script:AllScopes = @('CopilotPackages.Read.All', 'CopilotPackages.ReadWrite.All', 'ThreatHunting.Read.All', 'CustomDetection.ReadWrite.All', 'Policy.Read.All', 'IdentityRiskyAgent.Read.All', 'User.Read.All', 'AgentIdentity.Read.All',
                      'AgentIdentity.EnableDisable.All', 'AgentIdentity.ReadWrite.All', 'Group.Read.All', 'Application.Read.All',
                      'DelegatedPermissionGrant.Read.All', 'AuditLogsQuery.Read.All', 'IdentityRiskyAgent.ReadWrite.All', 'SecurityAlert.Read.All',
                      'Policy.ReadWrite.ConditionalAccess', 'User.RevokeSessions.All', 'DelegatedPermissionGrant.ReadWrite.All', 'AuditLog.Read.All', 'IdentityRiskEvent.Read.All')

# A sign-in failure explained in terms of what to do. A session that cannot show a sign-in window (a scheduled task, a
# non-interactive shell) fails with a message about window handles, which says nothing useful.
function Get-SignInHelp {
    param([string]$Message)
    if ($Message -match '(?i)cancel') {
        return ('Sign-in was cancelled before it finished. Run the command again and complete the Microsoft sign-in window, or add -DeviceCode to sign in with a code on any device. (Original error: ' + $Message.Split("`n")[0].Trim() + ')')
    }
    if ($Message -match 'window handle|InteractiveBrowserCredential|interactive') {
        return ('There is no saved sign-in that covers the permissions this mode needs, and this session cannot show a sign-in window. ' +
                'In a terminal on this PC, as the account that runs the tool, run: .\Agent365-Bulk-Actions.ps1 -SignIn. ' +
                'It signs in once; later runs, scheduled ones included, reuse it. (Original error: ' + $Message.Split("`n")[0].Trim() + ')')
    }
    if ($Message -match 'timed out') {
        return ($Message.Trim() + ' A device code must be entered within two minutes. Run .\Agent365-Bulk-Actions.ps1 -SignIn in a terminal instead, which has no such limit.')
    }
    $first = $Message.Split("`n")[0].Trim()
    $app = switch -Regex ($Message) {
        'AADSTS700016' { 'The app registration named by -ClientId was not found in that tenant. Check the application (client) id and -TenantId.' }
        'AADSTS50194' { 'The app registration is single-tenant, so sign-in needs -TenantId.' }
        'AADSTS50011' { 'The app registration has no matching redirect URI. Add http://localhost under Authentication > Mobile and desktop applications.' }
        'AADSTS7000218|AADSTS70002\b' { 'Device code sign-in needs "Allow public client flows" turned on in the app registration (Authentication).' }
        'AADSTS65001|AADSTS90094|AADSTS90008' { 'The app registration has not been granted a permission this mode needs. Add it under API permissions and grant admin consent.' }
    }
    if ($app) { return "$app (Original error: $first)" }
    $Message
}

# Why a sign-in window cannot be expected in this session, or an empty string when one can. A remote shell has no desktop to show it on.
function Get-NoWindowReason {
    if ($env:ACC_CLOUD -or "$env:AZUREPS_HOST_ENVIRONMENT" -like 'cloud-shell*') { return 'Azure Cloud Shell' }
    if ($env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY) { return 'an SSH session' }
    if ($IsLinux -and -not $env:DISPLAY -and -not $env:WAYLAND_DISPLAY) { return 'a session with no desktop' }
    ''
}

# A person at a terminal can read a device code; a scheduled task, a service or a pipe cannot.
function Test-SignInPromptPossible {
    [bool]([Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '(?i)^-noni' }))
}

# Has this account signed in with the tool or the Graph module before? A saved sign-in is reused without a window or a code.
$script:SavedSignInPath = Join-Path $HOME '.mg/mg.authrecord.json'
function Test-SavedSignIn {
    Test-Path -LiteralPath $script:SavedSignInPath
}

# A failed or cancelled sign-in makes the Graph module delete the saved session record, which leaves every later run, scheduled
# ones included, unable to sign in. Keep a copy and put it back when the attempt fails.
function Invoke-KeepingSavedSignIn {
    param([scriptblock]$Connect)
    $saved = if (Test-Path -LiteralPath $script:SavedSignInPath) { [IO.File]::ReadAllBytes($script:SavedSignInPath) }
    try { & $Connect }
    catch {
        if ($saved -and -not (Test-Path -LiteralPath $script:SavedSignInPath)) { [IO.File]::WriteAllBytes($script:SavedSignInPath, $saved) }
        throw
    }
}

# How the saved sign-in was made. The Graph module keeps a session made with a device code apart from one made with a window, and
# only the same kind of connection can reuse it, so the tool notes the kind next to the saved session.
function Get-SignInMethodPath {
    Join-Path $HOME '.mg/a365.signin-method'
}
function Get-SignInMethod {
    $f = Get-SignInMethodPath
    if (Test-Path -LiteralPath $f) { ([string](Get-Content -LiteralPath $f -Raw)).Trim() } else { '' }
}
function Set-SignInMethod {
    param([string]$Method)
    $f = Get-SignInMethodPath
    try {
        if ($Method -eq 'devicecode') { Set-Content -LiteralPath $f -Value 'devicecode' -Encoding ascii }
        else { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
    } catch { Write-Verbose $_.Exception.Message }
}

# Where a sign-in goes when no -TenantId was given. Entra refuses directory permissions at its common address (AADSTS70011), so it is the
# tenant of the saved session, or any work account for a first or fresh sign-in.
function Get-SignInTenant {
    param([switch]$Fresh)
    $tenant = ''
    if (-not $Fresh -and (Test-Path -LiteralPath $script:SavedSignInPath)) {
        try { $tenant = [string](Get-Content -Raw -LiteralPath $script:SavedSignInPath | ConvertFrom-Json).tenantId } catch { Write-Verbose $_.Exception.Message }
    }
    if ($tenant) { $tenant } else { 'organizations' }
}

# Sign in. The Microsoft sign-in window always comes first. Only when it cannot be shown (a remote shell, a server without a browser, a
# window that fails to open) and a person is at the terminal, fall back to a device code: a code and a page address printed here, to be
# entered on any device. A session made with a code can only be reused with a code, so an unattended or windowless run that finds one
# reuses it that way and asks for a new code only when it has expired; at a terminal with a desktop the window is tried first and
# replaces it (-Fresh, used by -SignIn, always starts over). A session nobody can answer (a scheduled task) gets one try and the
# instruction to sign in.
function Connect-GraphSession {
    param([hashtable]$Connect, [switch]$DeviceCode, [switch]$Fresh)
    if (-not $Connect.ContainsKey('TenantId')) { $Connect = $Connect + @{ TenantId = (Get-SignInTenant -Fresh:$Fresh) } }
    $person = Test-SignInPromptPossible
    $viaCode = {
        $c = $Connect.Clone(); $c['UseDeviceCode'] = $true
        if (-not (Test-SavedSignIn)) { Write-Host 'Signing in with a device code: open https://microsoft.com/devicelogin on any device and enter the code shown below. A code works for about two minutes.' -ForegroundColor Cyan }
        $tries = if ($person) { 3 } else { 1 }
        for ($try = 1; ; $try++) {
            try { Invoke-KeepingSavedSignIn { Connect-MgGraph @c }; Set-SignInMethod 'devicecode'; return }
            catch {
                $lapsed = $_.Exception.Message -match '(?i)timed out|expired|expire'
                if ($lapsed -and $try -ge $tries) { throw 'No code was entered in time. Run the command again and enter the code within two minutes of it appearing, or sign in on a machine where the Microsoft sign-in window can open (run -SignIn there).' }
                if (-not $lapsed) { throw (Get-SignInHelp $_.Exception.Message) }
                Write-Host 'The code expired before it was used. Getting a new one...' -ForegroundColor Yellow
            }
        }
    }
    if ($DeviceCode) { & $viaCode; return }
    # The window comes first. The one exception protects a session that already exists: when it was made with a code and nobody can be
    # shown a window (an unattended run, a remote shell), a window attempt could only fail and delete it, so reuse it with a code.
    if (-not $Fresh -and (Get-SignInMethod) -eq 'devicecode' -and (-not $person -or (Get-NoWindowReason))) { & $viaCode; return }
    if ($person -and -not (Test-SavedSignIn)) { Write-Host 'Signing in: a Microsoft sign-in window should open. If nothing appears, press Ctrl+C and run again with -DeviceCode.' -ForegroundColor DarkGray }
    try { Invoke-KeepingSavedSignIn { Connect-MgGraph @Connect }; Set-SignInMethod 'window' }
    catch {
        $msg = $_.Exception.Message
        $windowProblem = $msg -match '(?i)window handle|InteractiveBrowserCredential|interactive|browser|DISPLAY|timed out|timeout'
        $declined = $msg -match '(?i)cancel|AADSTS|denied|declined'
        if ($person -and $windowProblem -and -not $declined) {
            Write-Host 'A sign-in window could not be shown here, so signing in with a device code instead.' -ForegroundColor Yellow
            & $viaCode; return
        }
        throw (Get-SignInHelp $msg)
    }
}
# What Connect-MgGraph is given: the mode's scopes, plus the tenant and the app registration when chosen. With an app of your own,
# -SignIn asks for what that app was granted rather than for every permission the tool can use.
function New-ConnectSettings {
    param([string[]]$Scopes, [string]$Tenant, [string]$Client, [switch]$SignIn)
    if ($Client -and $Client -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "-ClientId must be the application (client) id of an app registration, a GUID. Got: $Client" }
    if ($Client -and -not $Tenant) { throw '-ClientId needs -TenantId: an app registration signs in through its own tenant.' }
    $connect = @{ NoWelcome = $true }
    if (-not ($Client -and $SignIn)) { $connect['Scopes'] = @($Scopes | Select-Object -Unique) }
    if ($Tenant) { $connect['TenantId'] = $Tenant }
    if ($Client) { $connect['ClientId'] = $Client }
    $connect
}

# --- sign in (delegated). Read-only paths need .Read.All; writes need .ReadWrite.All;
#     activity-based staleness also needs ThreatHunting.Read.All for Advanced Hunting ---
$readOnly = ($PSCmdlet.ParameterSetName -in @('List', 'Snapshot', 'Detail', 'Inventory', 'Compromise', 'DismissRisk', 'DeleteCandidates', 'AiActivity', 'AddSponsor', 'Accountability')) -or
            ($PSCmdlet.ParameterSetName -eq 'Policy' -and -not $Apply) -or
            ($PSCmdlet.ParameterSetName -in @('Select', 'Stale', 'Risky', 'FromCsv', 'Ownerless', 'Accountability') -and $Action -eq 'list')
$scopes = @(if ($readOnly) { 'CopilotPackages.Read.All' } else { 'CopilotPackages.ReadWrite.All' })
if (($PSCmdlet.ParameterSetName -eq 'Stale' -and $By -eq 'activity') -or
    $PSCmdlet.ParameterSetName -in @('Risky', 'Gui')) { $scopes += 'ThreatHunting.Read.All' }
if ($PSCmdlet.ParameterSetName -in @('Ownerless', 'Reassign', 'Gui')) { $scopes += 'User.Read.All', 'AgentIdentity.Read.All' }
if ($DisableIdentity -or $PSCmdlet.ParameterSetName -eq 'Gui') { $scopes += 'AgentIdentity.Read.All', 'AgentIdentity.EnableDisable.All' }
if ($PSCmdlet.ParameterSetName -in @('DeleteCandidates', 'Policy', 'Detail', 'Inventory', 'AiActivity') -or $RiskIndicators) { $scopes += 'ThreatHunting.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'AiActivity') { $scopes += 'AuditLogsQuery.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'Restrict') { $scopes += 'User.Read.All'; if ($AllowGroups) { $scopes += 'Group.Read.All' } }
if ($PSCmdlet.ParameterSetName -in @('Compromise', 'DismissRisk')) { $scopes += 'IdentityRiskyAgent.ReadWrite.All' }
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'confirmcompromised')) { $scopes += 'IdentityRiskyAgent.ReadWrite.All' }
if ($PSCmdlet.ParameterSetName -in @('Accountability', 'AddSponsor')) {
    $scopes += 'User.Read.All', 'AgentIdentity.Read.All'
    if ($Action -eq 'assign' -or $PSCmdlet.ParameterSetName -eq 'AddSponsor') { $scopes += 'AgentIdentity.ReadWrite.All' }
}
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'addsponsor|addowner')) { $scopes += 'AgentIdentity.ReadWrite.All', 'User.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'Policy' -and (Test-Path -LiteralPath $Policy)) {
    $policyText = Get-Content -Raw -LiteralPath $Policy
    if ($policyText -match '"aiActivity"') { $scopes += 'AuditLogsQuery.Read.All' }
    if ($policyText -match '"groups"\s*:\s*\[\s*"') { $scopes += 'Group.Read.All' }
}
if ($PSCmdlet.ParameterSetName -in @('Detail', 'Inventory')) { $scopes += 'User.Read.All', 'AgentIdentity.Read.All', 'Application.Read.All', 'DelegatedPermissionGrant.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'Policy') {
    $scopes += 'User.Read.All', 'AgentIdentity.Read.All'
    if ($Apply -and $policyText -match '"disableIdentity"\s*:\s*true') { $scopes += 'AgentIdentity.EnableDisable.All' }
}
if ($PSCmdlet.ParameterSetName -eq 'SignIn') { $scopes = $script:AllScopes }
if ($PSCmdlet.ParameterSetName -eq 'EndpointAi') { $scopes = @('ThreatHunting.Read.All') }
if ($PSCmdlet.ParameterSetName -eq 'BlockLocalAgent') { $scopes = @('ThreatHunting.Read.All', 'CustomDetection.ReadWrite.All') }
if ($PSCmdlet.ParameterSetName -eq 'UnblockLocalAgent') { $scopes = @('CustomDetection.ReadWrite.All') }
if ($PSCmdlet.ParameterSetName -eq 'CaCheck') { $scopes = @('CopilotPackages.Read.All', 'Policy.Read.All', 'IdentityRiskyAgent.Read.All', 'Application.Read.All', 'AgentIdentity.Read.All', 'ThreatHunting.Read.All', 'User.Read.All') }
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'blocklocalagent')) { $scopes += 'CustomDetection.ReadWrite.All' }
if ($PSCmdlet.ParameterSetName -eq 'AgentUsers') { $scopes = @('CopilotPackages.Read.All', 'ThreatHunting.Read.All', 'User.Read.All') }
if ($PSCmdlet.ParameterSetName -eq 'McpAccess') { $scopes = @('CopilotPackages.Read.All', 'ThreatHunting.Read.All', 'DelegatedPermissionGrant.Read.All', 'Application.Read.All', 'AgentIdentity.Read.All', 'User.Read.All', 'Policy.Read.All') }
if ($PSCmdlet.ParameterSetName -in 'BlockMcp', 'UnblockMcp') { $scopes = @('CopilotPackages.Read.All', 'ThreatHunting.Read.All', 'DelegatedPermissionGrant.Read.All', 'Application.Read.All', 'AgentIdentity.Read.All', 'User.Read.All', 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess') }
# Which write permission a permission change needs (a grant, a blueprint's inheritance, a Conditional Access fallback) is known
# only from its plan, so they are asked for once the plan is confirmed.
if ($PSCmdlet.ParameterSetName -in 'BlockMcp', 'UnblockMcp' -and $Via -eq 'Permission') { $scopes = @($scopes | Where-Object { $_ -ne 'Policy.ReadWrite.ConditionalAccess' }) }
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'revokemcpscope|grantmcpscope')) { $scopes += 'DelegatedPermissionGrant.ReadWrite.All', 'Application.Read.All', 'AgentIdentity.Read.All', 'User.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'revokemcpinherit|grantmcpinherit')) { $scopes += 'AgentIdentityBlueprint.ReadWrite.All', 'Application.Read.All' }
if ($RevokeSessions) { $scopes += 'User.RevokeSessions.All', 'User.Read.All', 'Application.Read.All', 'AgentIdentity.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'Undo' -and (Test-Path -LiteralPath $Undo) -and ((Get-Content -Raw -LiteralPath $Undo) -match 'blockmcp')) { $scopes += 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Application.Read.All', 'User.Read.All' }
if ($PSCmdlet.ParameterSetName -eq 'PolicyHits') { $scopes = @('CopilotPackages.Read.All', 'ThreatHunting.Read.All', 'SecurityAlert.Read.All', 'User.Read.All', 'AgentIdentity.Read.All', 'Application.Read.All') }
if (-not $ClientId -and $env:A365_BULK_ACTIONS_CLIENT_ID) { $ClientId = $env:A365_BULK_ACTIONS_CLIENT_ID }
if (-not $TenantId -and $env:A365_BULK_ACTIONS_TENANT_ID) { $TenantId = $env:A365_BULK_ACTIONS_TENANT_ID }
$script:ClientId = $ClientId
# ---------------------------------------------------------------------------------------------
# Is this the latest version? People run a copy they downloaded, and nothing else tells them it has aged. GitHub is asked at most once a day
# for the id of this script on main, and that is compared with this copy. It only ever leads to a notice: nothing is downloaded or run, and
# nothing about the tenant is sent. No answer, for whatever reason, means no notice. A git checkout belongs to someone working on the tool, a
# run nobody is watching has nobody to tell, and A365_BULK_ACTIONS_NO_UPDATE_CHECK=1 turns the check off.
# ---------------------------------------------------------------------------------------------
$script:LatestPage = 'https://github.com/AkramMSFT/Agent365-Bulk-Actions#quick-start'
$script:LatestTree = 'https://api.github.com/repos/AkramMSFT/Agent365-Bulk-Actions/git/trees/main'
$script:UpdateCheckFile = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }) 'Agent365-Bulk-Actions/update-check.json'

# The id git gives a file. Git uses SHA-1, and here the id is only compared, never trusted for anything. A checkout may hold CRLF line
# endings where the repository holds LF, and Latin-1 keeps every other byte as it is.
function Get-GitBlobId {
    param([string]$Path)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $body = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([byte[]]($latin1.GetBytes("blob $($body.Length)`0") + $body)) } finally { $sha.Dispose() }
    ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

# The id of this script on main: from the last answer when it is under a day old, or under an hour when GitHub gave none, otherwise from
# GitHub. An answer that cannot be had keeps the last one known, so a copy kept offline still hears what was last heard. An answer only
# counts for the copy it was given to: a fresh download must not be told it is out of date by what was true before it existed.
function Get-LatestBlobId {
    param([string]$CopyId, [string]$CacheFile = $script:UpdateCheckFile, [string]$FileName = 'Agent365-Bulk-Actions.ps1')
    $idPattern = '^[0-9a-f]{40}$'
    $known = ''
    if (Test-Path -LiteralPath $CacheFile) {
        try {
            $cached = Get-Content -Raw -LiteralPath $CacheFile | ConvertFrom-Json
            if ([string]$cached.Copy -eq $CopyId) {
                if ([string]$cached.Latest -match $idPattern) { $known = [string]$cached.Latest }
                $hours = ((Get-Date).ToUniversalTime() - ([datetime]$cached.At).ToUniversalTime()).TotalHours
                if ($hours -ge 0 -and $hours -lt $(if ($known) { 24 } else { 1 })) { return $known }
            }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $latest = $known
    try {
        $tree = Invoke-RestMethod -Uri $script:LatestTree -TimeoutSec 3 -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Agent365-Bulk-Actions' }
        $id = [string]@($tree.tree | Where-Object { $_.path -eq $FileName })[0].sha
        if ($id -match $idPattern) { $latest = $id }
    } catch { Write-Verbose $_.Exception.Message }
    try {
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $CacheFile)
        @{ At = (Get-Date).ToUniversalTime().ToString('o'); Copy = $CopyId; Latest = $latest } | ConvertTo-Json | Set-Content -LiteralPath $CacheFile -Encoding utf8
    } catch { Write-Verbose $_.Exception.Message }
    $latest
}

function Test-UpdateAvailable {
    param([string]$ScriptPath = $PSCommandPath)
    try {
        if ($env:A365_BULK_ACTIONS_NO_UPDATE_CHECK -or -not $ScriptPath -or -not (Test-SignInPromptPossible)) { return $false }
        if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $ScriptPath) '.git')) { return $false }
        $mine = Get-GitBlobId -Path $ScriptPath
        $latest = Get-LatestBlobId -CopyId $mine
        [bool]($latest -and $latest -ne $mine)
    } catch { Write-Verbose $_.Exception.Message; $false }
}

$script:UpdateAvailable = (-not $script:LoadOnly) -and (Test-UpdateAvailable)
if ($script:UpdateAvailable) { Write-Host "This copy is not the latest version of the tool. Get the latest: $script:LatestPage" -ForegroundColor Yellow }

if (-not $script:LoadOnly) {
    $connect = New-ConnectSettings -Scopes $scopes -Tenant $TenantId -Client $ClientId -SignIn:($PSCmdlet.ParameterSetName -eq 'SignIn')
    Connect-GraphSession -Connect $connect -DeviceCode:$DeviceCode -Fresh:($PSCmdlet.ParameterSetName -eq 'SignIn')
}

$script:ThrottleHits = 0   # incremented on every throttled retry; write loops watch it to adapt their pace
function Add-ThrottleHit { $script:ThrottleHits++ }
function Get-ThrottleHits { $script:ThrottleHits }

# The part of a failed Graph call worth reading: the service's own code and message, and which request it was.
function Format-GraphError {
    param([string]$Summary, [string]$Detail)
    $request = if ($Detail -match '^\s*(GET|POST|PATCH|PUT|DELETE)\s+https://graph\.microsoft\.com(\S+)') { "$($Matches[1]) $($Matches[2])" } else { '' }
    $service = ''
    # The body, not the diagnostic header that also holds JSON.
    $brace = $Detail.IndexOf('{"error"')
    if ($brace -ge 0) {
        try {
            $e = ($Detail.Substring($brace) | ConvertFrom-Json).error
            if ($e) { $service = (@($e.code, $e.message | Where-Object { $_ }) -join ': ') }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $text = if ($service) { "$Summary | $service" } else { $Summary }
    if ($request) { $text += " [$request]" }
    $text
}

# Graph call with retry on throttling (429) and transient 5xx, honouring Retry-After.
function Invoke-Graph {
    param([string]$Method = 'GET', [string]$Uri, [string]$Body, [string]$ContentType, [hashtable]$Headers)
    $call = @{ Method = $Method; Uri = $Uri }
    if ($Body) { $call['Body'] = $Body; $call['ContentType'] = $ContentType }
    if ($Headers) { $call['Headers'] = $Headers }
    for ($attempt = 1; ; $attempt++) {
        try { return Invoke-MgGraphRequest @call }
        catch {
            $resp = $_.Exception.Response
            $code = if ($resp -and $resp.StatusCode) { [int]$resp.StatusCode } else { 0 }
            $detail = "$($_.ErrorDetails.Message)"
            # The package service throttles with 424 "Too Many Requests" instead of 429. Any other 424 is a real dependency failure.
            $throttled = $code -ne 424 -or $detail -match 'Too Many Requests' -or -not $detail
            if ($code -notin 424, 429, 502, 503, 504 -or -not $throttled -or $attempt -ge 5) {
                if ($detail) { throw (Format-GraphError -Summary $_.Exception.Message -Detail ($detail -replace '\r?\n', ' ').Trim()) }
                throw
            }
            $wait = if ($code -eq 424) { [Math]::Max(10, 5 * $attempt) } else { [Math]::Pow(2, $attempt) }
            try { if ($resp.Headers.RetryAfter.Delta) { $wait = [Math]::Max($wait, $resp.Headers.RetryAfter.Delta.TotalSeconds) } } catch { Write-Verbose $_.Exception.Message }
            Add-ThrottleHit
            Write-Warning ("HTTP {0}; retrying in {1:N0}s (attempt {2}/5)." -f $code, $wait, $attempt)
            Wait-Responsive $wait
        }
    }
}

# Every item of a Graph list, following @odata.nextLink to the last page, or until about Max items when one is given.
function Get-GraphAll {
    param([string]$Uri, [hashtable]$Headers, [int]$Max = 0)
    $n = 0
    do {
        $page = Invoke-Graph -Uri $Uri -Headers $Headers
        foreach ($v in $page.value) { $v; $n++ }
        $Uri = if ($Max -and $n -ge $Max) { '' } else { [string]$page.'@odata.nextLink' }
    } while ($Uri)
}

# The service sends ownerId and the kinds firstParty, thirdParty, lob and shared, and now an owners list as well. The documentation
# names only the owners list and the kinds microsoft, external, custom and shared, so a package in that form is read the same way.
# ownerId is filled from owners only when the service sent no ownerId at all: the empty GUID it sends for no owner keeps its meaning.
$script:PackageTypeAliases = @{ 'microsoft' = 'firstParty'; 'external' = 'thirdParty'; 'custom' = 'lob' }
function ConvertTo-CatalogPackage {
    param($Package)
    if ($null -eq $Package) { return $Package }
    $isMap = $Package -is [System.Collections.IDictionary]
    $type = [string]$Package.type
    if ($script:PackageTypeAliases.ContainsKey($type)) { $Package.type = $script:PackageTypeAliases[$type] }
    $hasOwnerId = if ($isMap) { $Package.Contains('ownerId') } else { $Package.PSObject.Properties.Name -contains 'ownerId' }
    if (-not $hasOwnerId) {
        $user = @($Package.owners | Where-Object { [string]$_.resourceType -eq 'user' -and $_.resourceId } | Select-Object -First 1)
        $id = if ($user.Count) { [string]$user[0].resourceId } else { $null }
        if ($isMap) { $Package['ownerId'] = $id } else { $Package | Add-Member -NotePropertyName ownerId -NotePropertyValue $id }
    }
    $Package
}

function Get-Packages {
    param([switch]$AgentsOnly)
    $uri = if ($AgentsOnly) {
        "$Base`?`$filter=supportedHosts/any(h:h eq 'Copilot')"
    } else { $Base }
    $all = New-Object 'System.Collections.Generic.List[object]'
    $pages = 0
    do {
        $resp = Invoke-Graph -Uri $uri
        $pages++
        # Invoke-MgGraphRequest returns each item as a Hashtable; cast to PSCustomObject so
        # Select-Object / Format-Table can resolve displayName, id, isBlocked as real properties.
        foreach ($v in $resp.value) { $all.Add((ConvertTo-CatalogPackage ([pscustomobject]$v))) }
        $uri = $resp.'@odata.nextLink'
        if ($uri -and $pages % 5 -eq 0) { Write-Progress -Activity 'Reading the agent catalog' -Status ("{0} packages so far" -f $all.Count) }
    } while ($uri)
    if ($pages -ge 5) { Write-Progress -Activity 'Reading the agent catalog' -Completed }
    # The service does not apply the supportedHosts filter, so enforce it here.
    if ($AgentsOnly) { return @($all | Where-Object { @($_.supportedHosts) -contains 'Copilot' }) }
    $all.ToArray()
}

# Resolve a mix of package ids (P_ or T_) and display names to concrete catalog objects, so every
# target is validated and carries its current isBlocked state.
function Resolve-Packages {
    param([string[]]$Names, [object[]]$Catalog)
    if (-not $PSBoundParameters.ContainsKey('Catalog')) { $Catalog = @(Get-Packages) }
    $byId = @{}; $byName = @{}
    $index = {
        param($map, $key, $item)
        if ($null -eq $key) { return }
        if (-not $map.ContainsKey([string]$key)) { $map[[string]$key] = [System.Collections.Generic.List[object]]::new() }
        $map[[string]$key].Add($item)
    }
    foreach ($p in $Catalog) { & $index $byId $p.id $p; & $index $byName $p.displayName $p }
    $resolved = foreach ($n in $Names) {
        $map = if ($n -match '^[PT]_') { $byId } else { $byName }
        $hit = $map[$n]
        if (-not $hit) { throw "No package matching '$n'. Run -List to see names/ids." }
        if ($hit.Count -gt 1) { throw "Multiple packages named '$n'. Use the exact package id instead." }
        $hit[0]
    }
    @($resolved | Sort-Object id -Unique)
}

# ---------------------------------------------------------------------------------------------
# Scale: Graph JSON batching. Per-agent lookups are sent 20 at a time instead of one call each.
# ---------------------------------------------------------------------------------------------
$script:GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'

# Distinct values in first-seen order, case-sensitive like Select-Object -Unique, in linear time.
function Get-Distinct {
    param([Parameter(ValueFromPipeline)][AllowNull()][object]$InputObject)
    begin { $seen = [System.Collections.Generic.HashSet[object]]::new() }
    process { if ($seen.Add($InputObject)) { $InputObject } }
}

# A time as yyyy-MM-dd HH:mm, or an empty string when there is none.
function Format-When {
    param($Time)
    if ($Time) { ([datetime]$Time).ToString('yyyy-MM-dd HH:mm') } else { '' }
}

# The time a log record is written, in UTC and round-trip form.
function Get-LogTimestamp { (Get-Date).ToUniversalTime().ToString('o') }

# The record kept per user in the lookup caches; a missing user has the same shape with Exists = $false.
function New-UserInfo {
    param([string]$Id, $Body)
    if ($Body) {
        [pscustomobject]@{ Id = $Body.id; Upn = $Body.userPrincipalName; Name = $Body.displayName; Exists = $true; Enabled = [bool]$Body.accountEnabled; IsAgent = [bool]("$($Body.'@odata.type')" -match 'agentUser') }
    } else {
        [pscustomobject]@{ Id = $Id; Upn = ''; Name = ''; Exists = $false; Enabled = $false; IsAgent = $false }
    }
}

# Send requests through $batch in groups of 20. Throttled or transiently failed sub-requests are retried with
# back-off. Returns a hashtable: request id -> { Status, Body }. Requests are { id; method; url [; body; headers] }.
function Invoke-GraphBatch {
    param([object[]]$Requests, [ValidateSet('v1.0', 'beta')][string]$Version = 'v1.0', [string]$Activity,
          [ValidateRange(1, 20)][int]$ChunkSize = 20, [double]$PaceSeconds = 0)
    $results = @{}
    $pending = @($Requests)
    $total = $pending.Count
    $pace = $PaceSeconds
    for ($attempt = 1; $pending.Count -gt 0 -and $attempt -le 5; $attempt++) {
        $retry = @(); $wait = 0
        for ($i = 0; $i -lt $pending.Count; $i += $ChunkSize) {
            $chunk = @($pending[$i..([Math]::Min($i + $ChunkSize - 1, $pending.Count - 1))])
            $started = Get-Date
            $chunkThrottled = $false
            if ($Activity -and $total -gt 40) {
                Write-Progress -Activity $Activity -Status ("{0} of {1}" -f [Math]::Min($results.Count + $i, $total), $total) -PercentComplete ([Math]::Min(100, 100 * ($results.Count + $i) / [Math]::Max(1, $total)))
            }
            $resp = Invoke-Graph -Method POST -Uri "https://graph.microsoft.com/$Version/`$batch" -ContentType 'application/json' `
                -Body (@{ requests = $chunk } | ConvertTo-Json -Depth 8 -Compress)
            foreach ($r in @($resp.responses)) {
                $status = [int]$r.status
                # The package service throttles with 424 "Too Many Requests" rather than 429.
                $throttled = $status -in 429, 502, 503, 504 -or ($status -eq 424 -and (($r.body | ConvertTo-Json -Compress -Depth 5) -match 'Too Many Requests'))
                if ($throttled -and $attempt -lt 5) {
                    $retry += @($chunk | Where-Object { [string]$_.id -eq [string]$r.id } | Select-Object -First 1)
                    $ra = 0
                    if ($r.headers) { [void][int]::TryParse([string]$r.headers.'Retry-After', [ref]$ra) }
                    $backoff = if ($status -eq 424) { 5 * $attempt + 5 } else { [Math]::Pow(2, $attempt) }
                    $wait = [Math]::Max($wait, [Math]::Max($ra, $backoff))
                    $chunkThrottled = $true
                } else {
                    $results[[string]$r.id] = [pscustomobject]@{ Status = $status; Body = $r.body }
                }
            }
            # Slow down once per throttled chunk (not once per failed request), never beyond two seconds per request.
            if ($chunkThrottled) { $pace = [Math]::Min([Math]::Max($pace * 1.5, 0.3), 2) }
            elseif ($pace -gt $PaceSeconds) { $pace = [Math]::Max($PaceSeconds, $pace * 0.9) }   # ease back once clean
            if ($pace -gt 0) {
                $target = $pace * $chunk.Count
                $spent = ((Get-Date) - $started).TotalSeconds
                if ($spent -lt $target) { Wait-Responsive ($target - $spent) }
            }
        }
        $pending = @($retry)
        if ($pending.Count -gt 0) { Write-Warning ("{0} request(s) throttled; retrying in {1:N0}s." -f $pending.Count, $wait); Wait-Responsive $wait }
    }
    foreach ($p in $pending) { if (-not $results.ContainsKey([string]$p.id)) { $results[[string]$p.id] = [pscustomobject]@{ Status = 429; Body = $null } } }
    if ($Activity -and $total -gt 40) { Write-Progress -Activity $Activity -Completed }
    $results
}

# Service principals by application id in a few batched calls. Returns a map from app id to the first principal found, with the
# selected fields. Only GUIDs are looked up, so nothing else reaches the filter.
function Get-ServicePrincipalsByAppId {
    param([string[]]$AppIds, [string]$Select = 'id', [ValidateSet('v1.0', 'beta')][string]$Version = 'v1.0', [string]$Activity)
    $map = @{}
    $apps = @($AppIds | Where-Object { $_ -match $script:GuidPattern } | Get-Distinct)
    if ($apps.Count -eq 0) { return $map }
    $res = Invoke-GraphBatch -Version $Version -Activity $Activity -Requests @($apps | ForEach-Object { @{ id = $_; method = 'GET'; url = ("/servicePrincipals?`$filter=appId eq '{0}'&`$select={1}" -f $_, $Select) } })
    foreach ($a in $apps) {
        $r = $res[$a]
        $sp = if ($r -and $r.Status -eq 200) { @(Get-ItemList $r.Body.value)[0] }
        if ($sp) { $map[$a] = $sp }
    }
    $map
}

# Look up many users in a few calls and cache them (404 is cached as "does not exist"; other errors are not cached).
function Initialize-UserCache {
    param([string[]]$Ids)
    $need = @($Ids | Where-Object { $_ -match $script:GuidPattern -and $_ -ne '00000000-0000-0000-0000-000000000000' } |
              ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct | Where-Object { -not $script:UserCache.ContainsKey($_) })
    if ($need.Count -eq 0) { return }
    $reqs = @($need | ForEach-Object { @{ id = $_; method = 'GET'; url = "/users/$_`?`$select=id,displayName,userPrincipalName,accountEnabled" } })
    $res = Invoke-GraphBatch -Requests $reqs -Activity 'Resolving users'
    foreach ($id in $need) {
        $r = $res[$id]
        if ($r -and $r.Status -eq 200 -and $r.Body.id) {
            $script:UserCache[$id] = New-UserInfo $id $r.Body
        } elseif ($r -and $r.Status -eq 404) {
            $script:UserCache[$id] = New-UserInfo $id $null
        }
    }
}

# Owners of many agent identities in a few calls; their user records are cached too.
$script:IdentityOwnerCache = @{}
function Initialize-IdentityOwnerCache {
    param([string[]]$AgentIdentityIds)
    $need = @($AgentIdentityIds | Where-Object { $_ } | Get-Distinct | Where-Object { -not $script:IdentityOwnerCache.ContainsKey($_) })
    if ($need.Count -eq 0) { return }
    $reqs = @($need | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_/microsoft.graph.agentIdentity/owners?`$select=id" } })
    $res = Invoke-GraphBatch -Requests $reqs -Version beta -Activity 'Reading agent identity owners'
    foreach ($id in $need) {
        $r = $res[$id]
        if ($r -and $r.Status -eq 200) { $script:IdentityOwnerCache[$id] = @(@($r.Body.value) | Where-Object { $_.'@odata.type' -match 'graph\.user$' } | ForEach-Object { [string]$_.id }) }
        elseif ($r -and $r.Status -in 403, 404) { $script:IdentityOwnerCache[$id] = @() }
    }
    Initialize-UserCache -Ids @($need | ForEach-Object { $script:IdentityOwnerCache[$_] })
}

# Managers of many users in a few calls (404 = no manager).
$script:ManagerCache = @{}
function Initialize-ManagerCache {
    param([string[]]$UserIds)
    $need = @($UserIds | Where-Object { $_ -match $script:GuidPattern } | ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct | Where-Object { -not $script:ManagerCache.ContainsKey($_) })
    if ($need.Count -eq 0) { return }
    $reqs = @($need | ForEach-Object { @{ id = $_; method = 'GET'; url = "/users/$_/manager?`$select=id" } })
    $res = Invoke-GraphBatch -Requests $reqs -Activity 'Reading managers'
    foreach ($id in $need) {
        $r = $res[$id]
        if ($r -and $r.Status -eq 200 -and $r.Body.id) { $script:ManagerCache[$id] = [string]$r.Body.id } elseif ($r -and $r.Status -eq 404) { $script:ManagerCache[$id] = '' }
    }
    Initialize-UserCache -Ids @($need | ForEach-Object { $script:ManagerCache[$_] } | Where-Object { $_ })
}

$script:UserCache = @{}

# Look up a user by object id or UPN. Returns an object with Exists/Enabled, cached per run.
function Get-UserInfo {
    param([string]$IdOrUpn)
    if ([string]::IsNullOrWhiteSpace($IdOrUpn) -or $IdOrUpn -eq '00000000-0000-0000-0000-000000000000') {
        return New-UserInfo $IdOrUpn $null
    }
    $key = $IdOrUpn.ToLowerInvariant()
    if ($script:UserCache.ContainsKey($key)) { return $script:UserCache[$key] }
    try {
        $u = Invoke-Graph -Uri ("https://graph.microsoft.com/v1.0/users/{0}?`$select=id,displayName,userPrincipalName,accountEnabled" -f [uri]::EscapeDataString($IdOrUpn))
        $info = New-UserInfo $IdOrUpn $u
    } catch {
        # Only a user Graph says is not there is remembered as missing; a throttled or failed lookup is tried again next time.
        if ($_.Exception.Message -notmatch '\b404\b|NotFound|does not exist') { Write-Verbose "User lookup failed: $($_.Exception.Message)"; return New-UserInfo $IdOrUpn $null }
        $info = New-UserInfo $IdOrUpn $null
    }
    $script:UserCache[$key] = $info
    if ($info.Exists) { $script:UserCache[$info.Id.ToLowerInvariant()] = $info }
    $info
}

# The manager of a user, as a user object, or $null when none is set.
function Get-ManagerInfo {
    param([string]$UserId)
    $key = "$UserId".ToLowerInvariant()
    if ($script:ManagerCache.ContainsKey($key)) { if ($script:ManagerCache[$key]) { return Get-UserInfo $script:ManagerCache[$key] } else { return $null } }
    try {
        $m = Invoke-Graph -Uri ("https://graph.microsoft.com/v1.0/users/{0}/manager?`$select=id" -f $UserId)
        if ($m.id) { return Get-UserInfo $m.id }
    } catch { Write-Verbose $_.Exception.Message }
    $null
}

# People registered as owners of the agent's Entra identity, the nearest thing to a creator.
function Get-IdentityOwners {
    param([string]$AgentIdentityId)
    if (-not $AgentIdentityId) { return @() }
    if ($script:IdentityOwnerCache.ContainsKey($AgentIdentityId)) { return @($script:IdentityOwnerCache[$AgentIdentityId] | ForEach-Object { Get-UserInfo $_ }) }
    try {
        $r = Invoke-Graph -Uri ("https://graph.microsoft.com/beta/servicePrincipals/{0}/microsoft.graph.agentIdentity/owners?`$select=id" -f $AgentIdentityId)
        @($r.value | Where-Object { $_.'@odata.type' -match 'graph\.user$' } | ForEach-Object { Get-UserInfo $_.id })
    } catch { @() }
}

# The platform an agent runs on, as precisely as the data allows. The catalog names Copilot Studio, Foundry, Agent Builder,
# Bedrock, Vertex AI, Salesforce and SharePoint agents. Agents onboarded through the A365 SDK come back as "Not Available"
# there and "Other" in Defender, but they are the only packages that carry an Entra agent identity (Defender also records
# a blueprint), so that is how they are recognised. The remaining packages are Microsoft 365 apps from the store.
$script:PlatformAliases = @{ 'AmazonBedrock' = 'Amazon Bedrock'; 'GoogleVertexAI' = 'Google Vertex AI'; 'Microsoft Foundry' = 'Foundry'; 'Agent Builder in Microsoft 365 Copilot' = 'Microsoft 365 Copilot Agent Builder' }
function Get-PlatformLabel {
    param([object]$Package, [object]$Info)
    foreach ($candidate in @($Package.platform, $Info.Platform)) {
        if ($candidate -and $candidate -notin 'Not Available', 'Other') { return $(if ($script:PlatformAliases.ContainsKey([string]$candidate)) { $script:PlatformAliases[[string]$candidate] } else { [string]$candidate }) }
    }
    if ($Package.agentIdentityId -or $Info.BlueprintId) { return 'A365 SDK agent' }
    'Microsoft 365 app'
}

# The reassign API only moves a Copilot Studio shared agent from its current owner to another user: other agent
# kinds answer 500 ("Only Shared titles created by Copilot Studio can be reassigned") and an agent with no owner
# answers 424. Returns why an agent cannot be sent, or an empty string when it can.
function Get-ReassignBlock {
    param([object]$Package)
    if ($Package.type -ne 'shared') { return 'not a shared agent' }
    if ($Package.platform -notmatch 'Copilot Studio') { return 'not created by Copilot Studio' }
    if (-not $Package.ownerId -or $Package.ownerId -eq '00000000-0000-0000-0000-000000000000') { return 'no current owner (the service cannot assign one)' }
    ''
}
function Test-Reassignable {
    param([object]$Package)
    -not (Get-ReassignBlock $Package)
}

# Decide what to do about one shared agent's ownership. Order of preference:
#   1. keep a valid current owner, 2. the Entra agent identity owner, 3. that person's manager
#   (or the former owner's), 4. nobody: flag for a manual decision. Never guesses.
function Resolve-AgentOwner {
    param([object]$Package)
    $current = Get-UserInfo $Package.ownerId
    $result = [ordered]@{
        Id = $Package.id; DisplayName = $Package.displayName; Platform = $Package.platform
        CurrentOwnerId = $Package.ownerId; CurrentOwner = ''; State = ''; ProposedId = ''; Proposed = ''; Source = ''; Reason = ''
    }
    if ($current.Exists) { $result.CurrentOwner = $current.Upn }
    if ($current.Exists -and $current.Enabled) { $result.State = 'OK'; return [pscustomobject]$result }

    $result.Reason = if (-not $Package.ownerId -or $Package.ownerId -eq '00000000-0000-0000-0000-000000000000') { 'no owner' }
                     elseif (-not $current.Exists) { 'owner account no longer exists' } else { 'owner account is disabled' }

    $identityOwners = @(Get-IdentityOwners $Package.agentIdentityId)
    $pick = $identityOwners | Where-Object { $_.Enabled } | Select-Object -First 1
    if ($pick) {
        $result.State = 'Proposed'; $result.ProposedId = $pick.Id; $result.Proposed = $pick.Upn; $result.Source = 'Agent identity owner'
        return [pscustomobject]$result
    }
    # Manager chain: the identity owner if there is one, else the former owner (only possible while the account exists).
    foreach ($who in @($identityOwners | Select-Object -First 1) + @($current | Where-Object { $_.Exists })) {
        $mgr = Get-ManagerInfo $who.Id
        if ($mgr -and $mgr.Enabled) {
            $result.State = 'Proposed'; $result.ProposedId = $mgr.Id; $result.Proposed = $mgr.Upn; $result.Source = "Manager of $($who.Upn)"
            return [pscustomobject]$result
        }
    }
    $result.State = 'Needs review'
    [pscustomobject]$result
}

# Scan the catalog. Only shared agents are reassignable through the API; org-published (lob) agents are counted, not acted on.
function Get-OwnerReport {
    param([object[]]$Packages)
    $sharedAll = @($Packages | Where-Object { $_.type -eq 'shared' })
    $shared = @($sharedAll | Where-Object { Test-Reassignable $_ })
    Initialize-UserCache -Ids @($shared | ForEach-Object { $_.ownerId })
    $needsOwner = @($shared | Where-Object { $u = Get-UserInfo $_.ownerId; -not ($u.Exists -and $u.Enabled) })
    Initialize-IdentityOwnerCache -AgentIdentityIds @($needsOwner | ForEach-Object { $_.agentIdentityId })
    $managerFor = @($needsOwner | ForEach-Object {
        $io = @(Get-IdentityOwners $_.agentIdentityId | Select-Object -First 1)
        if ($io.Count -and -not ($io[0].Enabled)) { $io[0].Id } elseif (-not $io.Count) { $_.ownerId }
    })
    Initialize-ManagerCache -UserIds @($managerFor | Where-Object { $_ })
    $report = foreach ($p in $shared) { Resolve-AgentOwner $p }
    [pscustomobject]@{
        Items         = @($report | Where-Object { $_.State -ne 'OK' })
        OkCount       = @($report | Where-Object { $_.State -eq 'OK' }).Count
        OrgPublished  = @($Packages | Where-Object { $_.type -eq 'lob' -and -not $_.ownerId }).Count
        NoOwner       = @($sharedAll | Where-Object { (Get-ReassignBlock $_) -like 'no current owner*' }).Count
    }
}

function Show-OwnerPreview {
    param([object[]]$Items)
    $Items | Select-Object @{ n = 'agent'; e = { $_.DisplayName } }, @{ n = 'platform'; e = { $_.Platform } },
        @{ n = 'why'; e = { $_.Reason } }, @{ n = 'currentOwner'; e = { $_.CurrentOwner } },
        @{ n = 'status'; e = { $_.State } }, @{ n = 'proposedOwner'; e = { $_.Proposed } }, @{ n = 'basis'; e = { $_.Source } }, Id |
        Format-Table -AutoSize -Wrap | Out-Host
}

# Reassign each item to its NewOwnerId; honours -WhatIf, keeps going on error, and logs the previous owner so it can be undone.
function Invoke-OwnerReassign {
    param([object[]]$Items, [switch]$PassThru)
    if (-not $Items -or $Items.Count -eq 0) { Write-Host 'Nothing to reassign.'; return }
    $who = (Get-MgContext).Account
    Write-Host ("`nReassign {0} agent(s):" -f $Items.Count) -ForegroundColor Cyan
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0
    foreach ($i in $Items) {
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'reassign'
            Id = $i.Id; DisplayName = $i.DisplayName; WasOwner = $i.CurrentOwnerId; NewOwner = $i.NewOwnerId; Basis = $i.Source; Result = ''; Error = ''
        }
        if (-not (Test-Proceed ("{0} -> {1}" -f $i.DisplayName, $i.NewOwnerUpn) 'Reassign')) { $rec.Result = 'WhatIf' }
        else {
            try {
                Invoke-Graph -Method POST -Uri "$BaseBeta/$([uri]::EscapeDataString([string]$i.Id))/reassign" -Body (@{ userId = $i.NewOwnerId } | ConvertTo-Json) -ContentType 'application/json' | Out-Null
                Write-Host ("  OK   {0}  ->  {1}" -f $i.DisplayName, $i.NewOwnerUpn) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            } catch {
                Write-Host ("  FAIL {0}  -> {1}" -f $i.DisplayName, $_.Exception.Message) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
            }
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Done: {0} reassigned, {1} failed." -f $ok, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# ---------------------------------------------------------------------------------------------
# Access scope: who an agent is available to. Narrowing it is a softer containment than a block:
# the agent keeps running for the people left, and the previous scope is logged so Undo restores it.
# ---------------------------------------------------------------------------------------------
function Get-AccessLabel {
    param([string]$AvailableTo)
    switch ($AvailableTo) {
        'allowedForAll' { 'Everyone' } 'allowedForSome' { 'Some users or groups' } 'allowedForNone' { 'Nobody' }
        'acquiredForAll' { 'Everyone' } 'acquiredForSome' { 'Some users or groups' } 'acquiredForNone' { 'Nobody' }
        default { [string]$AvailableTo }
    }
}

# The API values for a target scope: None, Some (named users and groups) or All.
function ConvertTo-AccessTarget {
    param([ValidateSet('None', 'Some', 'All')][string]$To)
    switch ($To) {
        'None' { @{ Available = 'allowedForNone'; Deployed = 'acquiredForNone' } }
        'Some' { @{ Available = 'allowedForSome'; Deployed = 'acquiredForSome' } }
        'All'  { @{ Available = 'allowedForAll';  Deployed = 'acquiredForAll' } }
    }
}

# Users (UPN or id) and groups (name or id) to the {resourceType, resourceId} entries the API takes.
function Resolve-AccessEntities {
    param([string[]]$Users, [string[]]$Groups)
    $out = New-Object 'System.Collections.Generic.List[object]'
    foreach ($u in @($Users | Where-Object { $_ })) {
        $info = Get-UserInfo $u
        if (-not $info.Exists -or -not $info.Enabled) { throw "'$u' is not an existing, enabled user." }
        $out.Add([pscustomobject]@{ resourceType = 'user'; resourceId = $info.Id; Label = $info.Upn })
    }
    foreach ($g in @($Groups | Where-Object { $_ })) {
        $byId = $g -match $script:GuidPattern
        $uri = if ($byId) { "https://graph.microsoft.com/v1.0/groups/$g`?`$select=id,displayName" }
               else { ("https://graph.microsoft.com/v1.0/groups?`$filter=displayName eq '{0}'&`$select=id,displayName" -f [uri]::EscapeDataString(($g -replace "'", "''"))) }
        $r = Invoke-Graph -Uri $uri
        $hit = @(if ($byId) { $r } else { $r.value })
        if ($hit.Count -ne 1 -or -not $hit[0].id) { throw "Group '$g' matched $($hit.Count) group(s); use its object id." }
        $out.Add([pscustomobject]@{ resourceType = 'group'; resourceId = $hit[0].id; Label = $hit[0].displayName })
    }
    $out.ToArray()
}

# The request body for the PATCH. The list of users is only sent for "some"; deployment only when asked.
function New-AccessPatchBody {
    param([string]$AvailableTo, [object[]]$Allowed = @(), [string]$DeployedTo, [object[]]$Acquire = @(), [switch]$IncludeDeployment)
    $ref = { param($list) @(@($list) | Where-Object { $_ } | ForEach-Object { @{ resourceType = [string]$_.resourceType; resourceId = [string]$_.resourceId } }) }
    $body = [ordered]@{ availableTo = $AvailableTo }
    if ($AvailableTo -eq 'allowedForSome') { $body['allowedUsersAndGroups'] = @(& $ref $Allowed) }
    if ($IncludeDeployment -and $DeployedTo) {
        $body['deployedTo'] = $DeployedTo
        if ($DeployedTo -eq 'acquiredForSome') { $body['acquireUsersAndGroups'] = @(& $ref $Acquire) }
    }
    $body
}

# What an agent's package currently says about availability and deployment.
function Get-AccessState {
    param([object]$Detail)
    $list = { param($x) @(@($x) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ resourceType = [string]$_.resourceType; resourceId = [string]$_.resourceId } }) }
    [pscustomobject]@{
        AvailableTo = [string]$Detail.availableTo; Allowed = @(& $list $Detail.allowedUsersAndGroups)
        DeployedTo = [string]$Detail.deployedTo;   Acquire = @(& $list $Detail.acquireUsersAndGroups)
    }
}

function Test-SameEntities {
    param([object[]]$A, [object[]]$B)
    $key = { param($x) @(@($x) | Where-Object { $_ } | ForEach-Object { ('{0}:{1}' -f $_.resourceType, $_.resourceId).ToLowerInvariant() } | Sort-Object) -join '|' }
    (& $key $A) -eq (& $key $B)
}

# Change who can use each package. The scope it had before is read first and written to the log, so Undo can put it back.
# -OwnerOnly keeps each agent available to its own owner and nobody else.
function Invoke-AvailabilityChange {
    param([object[]]$Packages, [ValidateSet('None', 'Some', 'All')][string]$To, [object[]]$Entities = @(),
          [switch]$OwnerOnly, [switch]$IncludeDeployment, [switch]$PassThru)
    if (-not $Packages -or $Packages.Count -eq 0) { Write-Host 'Nothing to change.'; return }
    $target = ConvertTo-AccessTarget $To
    $who = (Get-MgContext).Account
    Write-Host ("`nChange who can use {0} agent(s): {1}" -f $Packages.Count, (Get-AccessLabel $target.Available)) -ForegroundColor Cyan
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0; $skip = 0
    foreach ($p in $Packages) {
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'restrict'
            Id = $p.id; DisplayName = $p.displayName; WasAvailableTo = ''; WasAllowed = ''; WasDeployedTo = ''; WasAcquire = ''
            IncludeDeployment = [bool]$IncludeDeployment; NewAvailableTo = $target.Available; NewAllowed = ''; Result = ''; Error = ''
        }
        try {
            $prev = Get-AccessState (Invoke-Graph -Uri "$Base/$($p.id)")
            $rec.WasAvailableTo = $prev.AvailableTo; $rec.WasAllowed = ConvertTo-Json -InputObject @($prev.Allowed) -Compress
            $rec.WasDeployedTo = $prev.DeployedTo;   $rec.WasAcquire = ConvertTo-Json -InputObject @($prev.Acquire) -Compress
            $entities = @($Entities)
            if ($OwnerOnly) {
                $o = Get-UserInfo $p.ownerId
                if (-not ($o.Exists -and $o.Enabled)) { throw 'no valid owner to keep it available to' }
                $entities = @([pscustomobject]@{ resourceType = 'user'; resourceId = $o.Id; Label = $o.Upn })
            }
            $rec.NewAllowed = (@($entities | ForEach-Object { $_.Label }) -join '; ')
            $sameScope = $prev.AvailableTo -eq $target.Available -and ($To -ne 'Some' -or (Test-SameEntities $prev.Allowed $entities))
            $sameDeploy = -not $IncludeDeployment -or ($prev.DeployedTo -eq $target.Deployed -and ($To -ne 'Some' -or (Test-SameEntities $prev.Acquire $entities)))
            if ($sameScope -and $sameDeploy) {
                Write-Host ("  SKIP {0}  (already {1})" -f $p.displayName, (Get-AccessLabel $target.Available).ToLowerInvariant()) -ForegroundColor DarkGray
                $rec.Result = 'Skipped'; $skip++
            }
            elseif (-not (Test-Proceed ("{0} -> {1}" -f $p.displayName, (Get-AccessLabel $target.Available)) 'Change who can use')) { $rec.Result = 'WhatIf' }
            else {
                $body = New-AccessPatchBody -AvailableTo $target.Available -Allowed $entities -DeployedTo $target.Deployed -Acquire $entities -IncludeDeployment:$IncludeDeployment
                Invoke-Graph -Method PATCH -Uri "$Base/$($p.id)" -Body ($body | ConvertTo-Json -Depth 5) -ContentType 'application/json' | Out-Null
                Write-Host ("  OK   {0}  ->  {1}{2}" -f $p.displayName, (Get-AccessLabel $target.Available), $(if ($rec.NewAllowed) { " ($($rec.NewAllowed))" } else { '' })) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            }
        } catch {
            Write-Host ("  FAIL {0}  -> {1}" -f $p.displayName, $_.Exception.Message) -ForegroundColor Red
            $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Done: {0} changed, {1} already set, {2} failed." -f $ok, $skip, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# Put back the availability that logged 'restrict' rows recorded.
function Invoke-AccessRestore {
    param([object[]]$Records, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0
    foreach ($r in $Records) {
        $rec = [ordered]@{ Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'restore-access'
                           Id = $r.Id; DisplayName = $r.DisplayName; RestoredTo = [string]$r.WasAvailableTo; Result = ''; Error = '' }
        try {
            $allowed = @(if ($r.WasAllowed) { ConvertFrom-Json ([string]$r.WasAllowed) })
            $acquire = @(if ($r.WasAcquire) { ConvertFrom-Json ([string]$r.WasAcquire) })
            $deploy = ([string]$r.IncludeDeployment) -eq 'True'
            $body = New-AccessPatchBody -AvailableTo ([string]$r.WasAvailableTo) -Allowed $allowed -DeployedTo ([string]$r.WasDeployedTo) -Acquire $acquire -IncludeDeployment:$deploy
            if (-not (Test-Proceed ("{0} -> {1}" -f $r.DisplayName, (Get-AccessLabel $r.WasAvailableTo)) 'Restore who can use')) { $rec.Result = 'WhatIf' }
            else {
                Invoke-Graph -Method PATCH -Uri "$Base/$([uri]::EscapeDataString([string]$r.Id))" -Body ($body | ConvertTo-Json -Depth 5) -ContentType 'application/json' | Out-Null
                Write-Host ("  OK   {0}  restored to {1}" -f $r.DisplayName, (Get-AccessLabel $r.WasAvailableTo)) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            }
        } catch {
            Write-Host ("  FAIL {0}  -> {1}" -f $r.DisplayName, $_.Exception.Message) -ForegroundColor Red
            $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Restored {0}, {1} failed." -f $ok, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# ---------------------------------------------------------------------------------------------
# Entra accountability: every agent identity should have a sponsor (the person accountable for why the agent
# exists and whether it is still needed) and may have owners (technical administrators). The package reassign API
# cannot help ownerless agents, but these relationships live on the agent identity and can be filled in there.
# ---------------------------------------------------------------------------------------------
$script:IdentitySponsorCache = @{}

# Sponsors of many agent identities in a few calls. A 403 is not cached: an unreadable identity must not look like one with no sponsor.
function Initialize-IdentitySponsorCache {
    param([string[]]$AgentIdentityIds)
    $need = @($AgentIdentityIds | Where-Object { $_ } | Get-Distinct | Where-Object { -not $script:IdentitySponsorCache.ContainsKey($_) })
    if ($need.Count -eq 0) { return }
    $reqs = @($need | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_/microsoft.graph.agentIdentity/sponsors?`$select=id" } })
    $res = Invoke-GraphBatch -Requests $reqs -Version beta -Activity 'Reading agent identity sponsors'
    foreach ($id in $need) {
        $r = $res[$id]
        if ($r -and $r.Status -eq 200) {
            $script:IdentitySponsorCache[$id] = @(@($r.Body.value) | ForEach-Object { [pscustomobject]@{ Id = [string]$_.id; Kind = $(if ($_.'@odata.type' -match 'group$') { 'group' } else { 'user' }) } })
        } elseif ($r -and $r.Status -eq 404) { $script:IdentitySponsorCache[$id] = @() }
    }
    Initialize-UserCache -Ids @($need | ForEach-Object { $script:IdentitySponsorCache[$_] } | Where-Object { $_.Kind -eq 'user' } | ForEach-Object { $_.Id })
}

function Test-HasSponsor {
    param([object]$Package)
    $sp = @($script:IdentitySponsorCache[$Package.agentIdentityId])
    if (@($sp | Where-Object { $_.Kind -eq 'group' }).Count) { return $true }
    @($sp | Where-Object { $_.Kind -eq 'user' } | ForEach-Object { Get-UserInfo $_.Id } | Where-Object { $_.Exists -and $_.Enabled }).Count -gt 0
}

function Test-HasIdentityOwner {
    param([object]$Package)
    @(Get-IdentityOwners $Package.agentIdentityId | Where-Object { $_.Exists -and $_.Enabled }).Count -gt 0
}

# Who should be accountable for one agent, in the same order the owner resolver uses: the agent's own owner, an owner of its
# identity, then the manager of either (or of the former owner). Never guesses beyond that: no candidate means review by hand.
function Resolve-AgentAccountability {
    param([object]$Package, [switch]$IncludeOwners)
    $idOwners = @(Get-IdentityOwners $Package.agentIdentityId)
    $hasOwner = @($idOwners | Where-Object { $_.Exists -and $_.Enabled }).Count -gt 0
    $sponsorGap = -not (Test-HasSponsor $Package); $ownerGap = [bool]$IncludeOwners -and -not $hasOwner
    $sponsorUpns = @(@($script:IdentitySponsorCache[$Package.agentIdentityId]) | ForEach-Object { if ($_.Kind -eq 'group') { '(group)' } else { (Get-UserInfo $_.Id).Upn } } | Where-Object { $_ }) -join '; '
    $r = [ordered]@{
        Id = $Package.id; DisplayName = $Package.displayName; Platform = Get-PlatformLabel $Package $null; IdentityId = $Package.agentIdentityId
        Sponsors = $sponsorUpns; IdentityOwners = (@($idOwners | ForEach-Object { $_.Upn }) -join '; ')
        SponsorGap = $sponsorGap; OwnerGap = $ownerGap; AddSponsor = $sponsorGap; AddOwner = $ownerGap
        Reason = ''; State = ''; ProposedId = ''; Proposed = ''; Source = ''
    }
    if (-not ($sponsorGap -or $ownerGap)) { $r.State = 'OK'; return [pscustomobject]$r }
    $r.Reason = (@($(if ($sponsorGap) { if ($sponsorUpns) { 'sponsors are disabled' } else { 'no sponsor' } }), $(if ($ownerGap) { 'no owner on the identity' })) | Where-Object { $_ }) -join ', '

    $pkgOwner = Get-UserInfo $Package.ownerId
    $pick = $null; $source = ''
    if ($pkgOwner.Exists -and $pkgOwner.Enabled -and -not $pkgOwner.IsAgent) { $pick = $pkgOwner; $source = 'Agent owner' }
    else {
        $idPick = $idOwners | Where-Object { $_.Exists -and $_.Enabled -and -not $_.IsAgent } | Select-Object -First 1
        if ($idPick) { $pick = $idPick; $source = 'Agent identity owner' }
        else {
            foreach ($who in @($idOwners | Select-Object -First 1) + @($pkgOwner | Where-Object { $_.Exists })) {
                $mgr = Get-ManagerInfo $who.Id
                if ($mgr -and $mgr.Enabled -and -not $mgr.IsAgent) { $pick = $mgr; $source = "Manager of $($who.Upn)"; break }
            }
        }
    }
    if ($pick) { $r.State = 'Proposed'; $r.ProposedId = $pick.Id; $r.Proposed = $pick.Upn; $r.Source = $source } else { $r.State = 'Needs review' }
    [pscustomobject]$r
}

# Scan agents that have an Entra identity and report those without a valid sponsor (and, with -IncludeOwners, without an owner).
function Get-AccountabilityReport {
    param([object[]]$Packages, [switch]$IncludeOwners)
    $withId = @($Packages | Where-Object { $_.agentIdentityId })
    Initialize-IdentitySponsorCache -AgentIdentityIds @($withId | ForEach-Object { $_.agentIdentityId })
    Initialize-IdentityOwnerCache -AgentIdentityIds @($withId | ForEach-Object { $_.agentIdentityId })
    Initialize-UserCache -Ids @($withId | ForEach-Object { $_.ownerId })
    $known = @($withId | Where-Object { $script:IdentitySponsorCache.ContainsKey($_.agentIdentityId) })
    $gaps = @($known | Where-Object { -not (Test-HasSponsor $_) -or ($IncludeOwners -and -not (Test-HasIdentityOwner $_)) })
    Initialize-ManagerCache -UserIds @(@($gaps | ForEach-Object { $_.ownerId }) + @($gaps | ForEach-Object { $script:IdentityOwnerCache[$_.agentIdentityId] }))
    $rows = @($known | ForEach-Object { Resolve-AgentAccountability -Package $_ -IncludeOwners:$IncludeOwners })
    [pscustomobject]@{
        Items = @($rows | Where-Object { $_.State -ne 'OK' }); OkCount = @($rows | Where-Object { $_.State -eq 'OK' }).Count
        Unreadable = $withId.Count - $known.Count; NoIdentity = @($Packages).Count - $withId.Count
    }
}

function Show-AccountabilityPreview {
    param([object[]]$Items)
    $Items | Select-Object @{ n = 'agent'; e = { $_.DisplayName } }, @{ n = 'platform'; e = { $_.Platform } }, @{ n = 'why'; e = { $_.Reason } },
        @{ n = 'sponsors'; e = { $_.Sponsors } }, @{ n = 'identityOwners'; e = { $_.IdentityOwners } },
        @{ n = 'status'; e = { $_.State } }, @{ n = 'proposed'; e = { $_.Proposed } }, @{ n = 'basis'; e = { $_.Source } } |
        Format-Table -AutoSize -Wrap | Out-Host
}

# Add the proposed person as sponsor and/or owner of each agent identity. Sponsor and owner are added separately, each logged so Undo can remove it.
function Invoke-AccountabilityAssign {
    param([object[]]$Items, [switch]$PassThru)
    if (-not $Items -or $Items.Count -eq 0) { Write-Host 'Nothing to assign.'; return }
    $who = (Get-MgContext).Account
    Write-Host ("`nAdd accountability for {0} agent(s):" -f $Items.Count) -ForegroundColor Cyan
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0
    foreach ($i in $Items) {
        foreach ($kind in @(if ($i.AddSponsor) { 'sponsor' }; if ($i.AddOwner) { 'owner' })) {
            $segment = if ($kind -eq 'sponsor') { 'sponsors' } else { 'owners' }
            $rec = [ordered]@{
                Timestamp = (Get-LogTimestamp); Operator = $who; Action = "add$kind"
                Id = $i.Id; DisplayName = $i.DisplayName; IdentityId = $i.IdentityId; UserId = $i.ProposedId; User = $i.Proposed; Basis = $i.Source; Result = ''; Error = ''
            }
            if (-not (Test-Proceed ("{0}: add {1} {2}" -f $i.DisplayName, $kind, $i.Proposed) 'Add accountability')) { $rec.Result = 'WhatIf' }
            else {
                try {
                    $uri = 'https://graph.microsoft.com/beta/servicePrincipals/{0}/microsoft.graph.agentIdentity/{1}/$ref' -f $i.IdentityId, $segment
                    $body = @{ '@odata.id' = "https://graph.microsoft.com/beta/directoryObjects/$($i.ProposedId)" } | ConvertTo-Json
                    Invoke-Graph -Method POST -Uri $uri -Body $body -ContentType 'application/json' | Out-Null
                    Write-Host ("  OK   {0}  +{1}  {2}" -f $i.DisplayName, $kind, $i.Proposed) -ForegroundColor Green
                    $rec.Result = 'Done'; $ok++
                } catch {
                    $msg = $_.Exception.Message
                    if ($kind -eq 'sponsor' -and $msg -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $msg += ' (Microsoft documents adding a sponsor as an application-permission call; add an owner instead with -IncludeOwners, or use the Entra admin center.)' }
                    Write-Host ("  FAIL {0}  +{1} -> {2}" -f $i.DisplayName, $kind, $msg) -ForegroundColor Red
                    $rec.Result = 'Failed'; $rec.Error = $msg; $fail++
                }
            }
            $log.Add([pscustomobject]$rec)
        }
    }
    Write-Host ("Done: {0} added, {1} failed." -f $ok, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# Remove what logged 'addsponsor' / 'addowner' rows added.
function Invoke-AccountabilityRemove {
    param([object[]]$Records)
    $who = (Get-MgContext).Account
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0
    foreach ($r in $Records) {
        $segment = if ($r.Action -eq 'addsponsor') { 'sponsors' } else { 'owners' }
        $rec = [ordered]@{ Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'remove-' + $segment.TrimEnd('s')
                           Id = $r.Id; DisplayName = $r.DisplayName; IdentityId = $r.IdentityId; UserId = $r.UserId; User = $r.User; Result = ''; Error = '' }
        if (-not (Test-Proceed ("{0}: remove {1} {2}" -f $r.DisplayName, $segment.TrimEnd('s'), $r.User) 'Remove accountability')) { $rec.Result = 'WhatIf' }
        else {
            try {
                $uri = 'https://graph.microsoft.com/beta/servicePrincipals/{0}/microsoft.graph.agentIdentity/{1}/{2}/$ref' -f [uri]::EscapeDataString([string]$r.IdentityId), $segment, [uri]::EscapeDataString([string]$r.UserId)
                Invoke-Graph -Method DELETE -Uri $uri | Out-Null
                Write-Host ("  OK   {0}  -{1}  {2}" -f $r.DisplayName, $segment.TrimEnd('s'), $r.User) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            } catch {
                Write-Host ("  FAIL {0}  -> {1}" -f $r.DisplayName, $_.Exception.Message) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
            }
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Removed {0}, {1} failed." -f $ok, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
}

# ---------------------------------------------------------------------------------------------
# Endpoint AI: local AI agents and shadow AI on devices onboarded to Microsoft Defender for Endpoint.
# Defender's own discovery (AgentsInfo, platform LocalAgents) names each agent with its vendor, trust and auto-approve
# settings and MCP servers. Endpoint telemetry adds what ran, what it talked to, what it listens on, which version is
# installed and which alerts hit the device. Everything here is read-only.
# ---------------------------------------------------------------------------------------------

function New-AiTool {
    param([string]$Key, [string]$Name, [string]$Vendor, [string]$Category, [string]$NamePattern, [string[]]$Processes = @(), [string]$PathPattern = '', [string[]]$Software = @())
    [pscustomobject]@{ Key = $Key; Name = $Name; Vendor = $Vendor; Category = $Category; NamePattern = $NamePattern; Processes = @($Processes); PathPattern = $PathPattern; Software = @($Software) }
}

# The tools the discovery recognises. Defender names an agent (NamePattern); telemetry names its process and install.
# The first match wins, so a more specific entry (a path) goes before the general one.
$script:EndpointAiCatalog = @(
    New-AiTool 'claude-desktop' 'Claude Desktop' 'Anthropic' 'Desktop assistant' 'claude desktop' @('claude.exe', 'claude') 'WindowsApps.Claude_|AnthropicClaude|Claude\.app' @('claude')
    New-AiTool 'claude-code' 'Claude Code' 'Anthropic' 'Coding agent' 'claude code' @('claude.exe', 'claude')
    New-AiTool 'copilot-cli' 'GitHub Copilot CLI' 'GitHub' 'Coding agent' 'copilot cli' @('copilot.exe', 'copilot')
    New-AiTool 'codex-cli' 'Codex CLI' 'OpenAI' 'Coding agent' 'codex' @('codex.exe', 'codex')
    New-AiTool 'gemini-cli' 'Gemini CLI' 'Google' 'Coding agent' 'gemini' @('gemini.exe', 'gemini')
    New-AiTool 'cursor' 'Cursor' 'Anysphere' 'Agentic IDE' 'cursor' @('cursor.exe', 'cursor') '' @('cursor')
    New-AiTool 'windsurf' 'Windsurf' 'Codeium' 'Agentic IDE' 'windsurf' @('windsurf.exe', 'windsurf') '' @('windsurf')
    New-AiTool 'chatgpt-desktop' 'ChatGPT Desktop' 'OpenAI' 'Desktop assistant' 'chatgpt' @('chatgpt.exe', 'chatgpt') '' @('chatgpt')
    New-AiTool 'm365-copilot' 'Microsoft 365 Copilot' 'Microsoft' 'Desktop assistant' 'microsoft 365 copilot|m365 ?copilot' @('m365copilot.exe')
    New-AiTool 'openclaw' 'OpenClaw' 'OpenClaw' 'Local agent' 'openclaw' @('openclaw.exe', 'openclaw') '' @('openclaw')
    New-AiTool 'ollama' 'Ollama' 'Ollama' 'Local model runtime' 'ollama' @('ollama.exe', 'ollama app.exe', 'ollama') '' @('ollama')
    New-AiTool 'lm-studio' 'LM Studio' 'LM Studio' 'Local model runtime' 'lm ?studio' @('lm studio.exe', 'lmstudio.exe', 'lm-studio') '' @('lm studio', 'lm_studio', 'lmstudio')
    New-AiTool 'llama-cpp' 'llama.cpp' 'llama.cpp' 'Local model runtime' 'llama\.cpp|llama-server' @('llama-server.exe', 'llama-cli.exe', 'llama-server', 'llama-cli')
    New-AiTool 'gpt4all' 'GPT4All' 'Nomic' 'Local model runtime' 'gpt4all' @('gpt4all.exe') '' @('gpt4all')
    New-AiTool 'msty' 'Msty' 'Msty' 'Local model runtime' '^msty' @('msty.exe') '' @('msty')
    New-AiTool 'anythingllm' 'AnythingLLM' 'Mintplex Labs' 'Local model runtime' 'anythingllm' @('anythingllm.exe') '' @('anythingllm')
    New-AiTool 'mcp-server' 'MCP server (local)' '' 'MCP server' 'mcp'
    New-AiTool 'mcp-config' 'MCP configuration file' '' 'MCP server' '^$'
    New-AiTool 'model-files' 'Local model files' '' 'Local model runtime' '^$'
)

$script:EndpointAiDomains = @('openai.com', 'chatgpt.com', 'anthropic.com', 'claude.ai', 'claude.com', 'generativelanguage.googleapis.com', 'gemini.google.com',
                              'aistudio.google.com', 'mistral.ai', 'groq.com', 'openrouter.ai', 'huggingface.co', 'together.ai', 'together.xyz', 'cohere.com',
                              'replicate.com', 'deepseek.com', 'x.ai', 'perplexity.ai', 'githubcopilot.com', 'cursor.sh', 'cursor.com', 'windsurf.com',
                              'codeium.com', 'ollama.com', 'ollama.ai', 'lmstudio.ai')
$script:EndpointAiPorts = @(11434, 1234, 8188, 7860)
# Flags that make a coding agent run tools without asking.
$script:EndpointAiApprovalFlags = @('--dangerously-skip-permissions', '--dangerously-bypass-approvals-and-sandbox', '--yolo', '--full-auto', '--allow-all-tools', '--allow-all-paths', '--allow-all-urls')
$script:EndpointAiMcpHints = @('@modelcontextprotocol', 'mcp-server', 'mcp_server', 'server-filesystem')
$script:EndpointAiAlertPattern = 'SuspPrompt|prompt injection|jailbreak|AI agent|MCP|LLM|Copilot|Ollama|Claude|ChatGPT'

function ConvertTo-KqlList {
    param([string[]]$Items)
    (@($Items | ForEach-Object { '"' + ($_ -replace '\\', '\\' -replace '"', '\"') + '"' })) -join ', '
}

# Which catalog tool is this: by the name Defender gave it, or by the process (and where it runs from).
function Resolve-EndpointAiTool {
    param([string]$DefenderName, [string]$Process, [string]$Path)
    foreach ($t in $script:EndpointAiCatalog) {
        if ($DefenderName -and $t.NamePattern -and $DefenderName -match $t.NamePattern) { return $t }
        if ($Process -and @($t.Processes) -contains $Process.ToLowerInvariant() -and (-not $t.PathPattern -or $Path -match $t.PathPattern)) { return $t }
    }
    $null
}

function ConvertTo-EndpointTime {
    param($Value)
    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    # Advanced Hunting returns UTC times; the pages compare them with the local clock.
    if ($Value -is [datetime]) { return $(if ($Value.Kind -eq [DateTimeKind]::Utc) { $Value.ToLocalTime() } else { $Value }) }
    try { [datetimeoffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture).LocalDateTime } catch { $null }
}

# A command line for people to read: what ran, not the prompt it was given or a credential it carried.
function Protect-CommandLine {
    param([string]$Text, [int]$Max = 220)
    if (-not $Text) { return '' }
    $t = $Text -replace '(?i)(\s(?:-p|--prompt|-m|--message|--print|-c)\s+)("[^"]*"|''[^'']*''|\S+)', '$1"<prompt hidden>"'
    $t = $t -replace '(?i)(--?(?:api[-_]?key|token|password|secret|authorization|auth)(?:\s+|=))\S+', '$1***'
    $t = $t -replace '(?i)\bsk-[A-Za-z0-9_\-]{12,}', 'sk-***' -replace '(?i)Bearer\s+\S+', 'Bearer ***'
    $t = $t -replace '(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PWD)[A-Z0-9_]*\s*[=:]\s*)("[^"]*"|''[^'']*''|\S+)', '$1***'
    $t = $t -replace '\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,})', '***'
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    $t
}

# A list given to `pwsh -File` (a scheduled task, for example) arrives as one string with commas in it, so split it here.
function ConvertTo-NameList {
    param([string[]]$Values)
    @($Values | ForEach-Object { $_ -split '\s*[,;]\s*' } | Where-Object { $_ })
}
# The Advanced Hunting queries. Each one is narrow and summarised on the service so the result stays small.
# Processes and Network scan their table once and return two summaries, each row naming its set in the Set column.
function Get-EndpointAiQueries {
    param([int]$Days = 30)
    $procs = ConvertTo-KqlList @($script:EndpointAiCatalog | ForEach-Object { $_.Processes } | Where-Object { $_ } | Get-Distinct)
    $soft = ConvertTo-KqlList @($script:EndpointAiCatalog | ForEach-Object { $_.Software } | Where-Object { $_ } | Get-Distinct)
    $domains = ConvertTo-KqlList $script:EndpointAiDomains
    $flags = ConvertTo-KqlList $script:EndpointAiApprovalFlags
    $mcp = ConvertTo-KqlList $script:EndpointAiMcpHints
    $ports = $script:EndpointAiPorts -join ', '
    [ordered]@{
        Agents = @"
AgentsInfo
| where Platform == "LocalAgents"
| summarize arg_max(Timestamp, *), FirstSeen = min(Timestamp) by AgentId
| extend m = todynamic(RawAgentInfo).localAgentMetadata
| project AgentId, Name, Version, LifecycleStatus, LastSeen = Timestamp, FirstSeen,
          Vendor = tostring(m.vendor), Process = tostring(m.relatedProcess), Trusted = tostring(m.trustedProcess),
          AutoApprove = tostring(m.autoApprove), Device = tostring(m.deviceName), DeviceId = tostring(m.machineId),
          Account = tostring(m.accountName), Upn = tostring(m.upn), McpServers, DeclaredTools, LocalMcps = m.localMcps
"@
        Processes = @"
let events = materialize(DeviceProcessEvents
| where Timestamp > ago(${Days}d)
| where FileName in~ ($procs) or ProcessCommandLine has_any ($mcp)
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, AccountName, InitiatingProcessFileName, ProcessCommandLine);
let tools = events
| where FileName in~ ($procs)
| summarize Runs = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Accounts = make_set(AccountName, 5),
            Parents = make_set(InitiatingProcessFileName, 5), ActiveAt = make_set(bin(Timestamp, 10m), 300), Command = take_any(substring(ProcessCommandLine, 0, 400)),
            FlagCommand = take_anyif(substring(ProcessCommandLine, 0, 400), ProcessCommandLine has_any ($flags))
    by DeviceId, DeviceName, FileName, FolderPath
| top 400 by Runs;
let servers = events
| where ProcessCommandLine has_any ($mcp)
| where FileName !in~ ($procs)
| summarize Runs = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Accounts = make_set(AccountName, 5),
            Parent = take_any(InitiatingProcessFileName) by DeviceId, DeviceName, FileName, Command = substring(ProcessCommandLine, 0, 300)
| top 200 by Runs;
union (tools | extend Set = "Processes"), (servers | extend Set = "Mcp")
| sort by Runs desc
"@
        Network = @"
let events = materialize(DeviceNetworkEvents
| where Timestamp > ago(${Days}d)
| where InitiatingProcessFileName in~ ($procs) or RemoteUrl has_any ($domains) or LocalPort in ($ports)
| project Timestamp, ActionType, DeviceId, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP, LocalIP, LocalPort);
let outbound = events
| where ActionType != "ListeningConnectionCreated"
| where InitiatingProcessFileName in~ ($procs) or RemoteUrl has_any ($domains)
| extend Host = tostring(parse_url(iff(RemoteUrl has "://", RemoteUrl, strcat("https://", RemoteUrl))).Host)
| extend Host = iff(isempty(Host), RemoteIP, Host)
| summarize Hits = count(), LastSeen = max(Timestamp) by DeviceId, DeviceName, Process = InitiatingProcessFileName, Host
| top 600 by Hits;
let listening = events
| where ActionType == "ListeningConnectionCreated"
| where InitiatingProcessFileName in~ ($procs) or LocalPort in ($ports)
| summarize Hits = count(), LastSeen = max(Timestamp) by DeviceId, DeviceName, Process = InitiatingProcessFileName, LocalIP, LocalPort
| top 400 by Hits;
union (outbound | extend Set = "Outbound"), (listening | extend Set = "Listening")
| sort by Hits desc
"@
        Files = @"
DeviceFileEvents
| where Timestamp > ago(${Days}d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| where FileName in~ ("claude_desktop_config.json", ".mcp.json", "mcp.json", "mcp_config.json", "mcp-servers.json") or FileName endswith ".gguf" or FileName endswith ".safetensors"
| extend Kind = iff(FileName endswith ".gguf" or FileName endswith ".safetensors", "Model file", "MCP configuration")
| summarize Files = dcount(strcat(FolderPath, FileName)), LastSeen = max(Timestamp), Example = take_any(strcat(FolderPath, "\\", FileName)) by DeviceId, DeviceName, Kind
"@
        Software = @"
DeviceTvmSoftwareInventory
| where SoftwareName has_any ($soft)
| project DeviceId, DeviceName, SoftwareName, SoftwareVendor, SoftwareVersion
"@
        Vulnerabilities = @"
DeviceTvmSoftwareVulnerabilities
| where SoftwareName has_any ($soft)
| summarize Cves = dcount(CveId), Critical = dcountif(CveId, VulnerabilitySeverityLevel == "Critical"), High = dcountif(CveId, VulnerabilitySeverityLevel == "High"),
            Example = take_anyif(CveId, VulnerabilitySeverityLevel in ("Critical", "High")) by DeviceId, DeviceName, SoftwareName, SoftwareVersion
"@
        Coverage = @"
DeviceInfo
| summarize arg_max(Timestamp, OnboardingStatus) by DeviceId
| summarize Devices = count() by OnboardingStatus
"@
    }
}

function Get-EndpointAiAlertQuery {
    param([int]$Days, [string[]]$DeviceNames)
    $names = ConvertTo-KqlList @($DeviceNames | Where-Object { $_ })
@"
AlertEvidence
| where Timestamp > ago(${Days}d)
| where DeviceName in~ ($names)
| summarize by AlertId, DeviceName
| join kind=inner (AlertInfo | where Timestamp > ago(${Days}d) | project AlertId, Timestamp, Title, Severity, Category, DetectionSource) on AlertId
| project DeviceName, AlertId, Timestamp, Title, Severity, Category, DetectionSource
| top 300 by Timestamp
"@
}

function Get-EndpointAiDeviceQuery {
    param([string[]]$DeviceIds)
    $ids = ConvertTo-KqlList @($DeviceIds | Where-Object { $_ })
@"
DeviceInfo
| where DeviceId in ($ids)
| summarize arg_max(Timestamp, *) by DeviceId
| project DeviceId, DeviceName, OSPlatform, OnboardingStatus, DeviceType, ExposureLevel, IsInternetFacing, AssetValue, LoggedOnUsers
"@
}

# Level and reasons for one discovered tool, from its evidence. Each rule says why, so the result can be argued with.
# Every reason has a full sentence for the evidence view and a short form for the table.
function Get-EndpointAiRisk {
    param([object]$Row)
    $reasons = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Level, [string]$Text, [string]$Short) $reasons.Add([pscustomobject]@{ Level = $Level; Text = $Text; Short = $Short }) }
    $e = $Row.Evidence
    if ($Row.AutoApprove -eq 'true') { & $add 'High' 'Acts without asking for approval (Defender reports auto-approve on).' 'Approves its own actions' }
    if ($e.Flag) { & $add 'High' ("Started with a flag that skips approvals: {0}." -f $e.Flag) ("Started with {0}" -f $e.Flag) }
    foreach ($l in @($e.Listeners | Where-Object { $_.Exposed })) {
        & $add 'High' ("Listens beyond this device on {0}:{1} ({2}), so other machines can reach it." -f $l.Ip, $l.Port, $l.Process) ("Reachable from the network on {0}:{1}" -f $l.Ip, $l.Port)
    }
    foreach ($s in @($e.Software | Where-Object { $_.Critical -gt 0 })) {
        & $add 'High' ("{0} {1} has {2} critical vulnerabilit{3}." -f $s.Name, $s.Version, $s.Critical, $(if ($s.Critical -eq 1) { 'y' } else { 'ies' })) ("{0} critical CVE{1} in {2}" -f $s.Critical, $(if ($s.Critical -ne 1) { 's' }), $s.Version)
    }
    foreach ($s in @($e.Software | Where-Object { $_.High -gt 0 -and $_.Critical -eq 0 })) {
        & $add 'Medium' ("{0} {1} has {2} high-severity vulnerabilit{3}." -f $s.Name, $s.Version, $s.High, $(if ($s.High -eq 1) { 'y' } else { 'ies' })) ("{0} high CVE{1} in {2}" -f $s.High, $(if ($s.High -ne 1) { 's' }), $s.Version)
    }
    $ai = @($e.Alerts | Where-Object { $_.AiRelated -and $_.Near })
    if ($ai.Count) {
        $worst = if (@($ai | Where-Object { $_.Severity -in 'High', 'Critical' }).Count) { 'High' } else { 'Medium' }
        & $add $worst ("{0} AI-related alert{1} fired within 15 minutes of this tool's activity, such as '{2}'. Defender names the device, not the process, so this is a timing match." -f $ai.Count, $(if ($ai.Count -ne 1) { 's' }), $ai[0].Title) ("{0} AI-related alert{1} near its activity" -f $ai.Count, $(if ($ai.Count -ne 1) { 's' }))
    }
    if ($Row.Trusted -eq 'false') { & $add 'Medium' 'Its host process is not trusted.' 'Host process not trusted' }
    if (@($e.LocalMcps | Where-Object { $_.Unpinned }).Count) { & $add 'Medium' 'Runs a local MCP server through a package runner that fetches code when it starts (npx, uvx or similar).' 'Local MCP server fetched at start' }
    if ($e.AssetValue -eq 'High') { & $add 'Medium' 'Runs on a device Defender rates as high value.' 'High-value device' }
    elseif ($e.ExposureLevel -eq 'High') { & $add 'Low' 'Runs on a device with a High exposure level.' 'Device exposure High' }
    $remote = $e.RemoteMcps.Count; $local = $e.LocalMcps.Count
    if ($remote -or $local) { & $add 'Low' ("MCP servers configured: {0} remote, {1} local." -f $remote, $local) ("{0} MCP server{1}" -f ($remote + $local), $(if (($remote + $local) -ne 1) { 's' })) }
    foreach ($f in $e.Files) { & $add 'Low' ("{0}: {1} file{2} written (for example {3})." -f $f.Kind, $f.Files, $(if ($f.Files -ne 1) { 's' }), $f.Example) ("{0}: {1} written" -f $f.Kind, $f.Files) }
    if ($Row.Status -eq 'Unsanctioned') { & $add 'Low' 'Not on the list of tools you have sanctioned.' 'Not sanctioned' }
    $sorted = @($reasons | Sort-Object { -(Get-SevRank $_.Level) })
    $level = if ($sorted.Count) { $sorted[0].Level } else { 'None' }
    [pscustomobject]@{ Level = $level; Reasons = $sorted }
}
# Turn the query results into one row per tool and device, with its evidence and risk.
function New-EndpointAiRows {
    param([hashtable]$Data, [string[]]$Sanctioned = @(), [hashtable]$Blocks = @{})
    $rows = @{}
    $idByName = @{}
    foreach ($set in 'Processes', 'Outbound', 'Listening', 'Software', 'Vulnerabilities', 'Files', 'Devices') {
        foreach ($r in @($Data[$set])) { if ($r.DeviceId -and $r.DeviceName) { $idByName[([string]$r.DeviceName).ToLowerInvariant()] = [string]$r.DeviceId } }
    }
    $deviceInfo = @{}
    foreach ($d in @($Data.Devices)) { $deviceInfo[[string]$d.DeviceId] = $d }

    $getRow = {
        param($Tool, [string]$DeviceId, [string]$DeviceName)
        if (-not $DeviceId -and $DeviceName) { $DeviceId = $idByName[$DeviceName.ToLowerInvariant()] }
        $dev = if ($DeviceId) { $DeviceId } else { ([string]$DeviceName).ToLowerInvariant() }
        $key = '{0}|{1}' -f $Tool.Key, $dev
        if (-not $rows.ContainsKey($key)) {
            $ev = [pscustomobject]@{
                Processes = New-Object 'System.Collections.Generic.List[object]'; Hosts = New-Object 'System.Collections.Generic.List[object]'
                Listeners = New-Object 'System.Collections.Generic.List[object]'; Files = New-Object 'System.Collections.Generic.List[object]'
                Software = New-Object 'System.Collections.Generic.List[object]'; Alerts = New-Object 'System.Collections.Generic.List[object]'
                RemoteMcps = New-Object 'System.Collections.Generic.List[object]'; LocalMcps = New-Object 'System.Collections.Generic.List[object]'
                Flag = ''; ExposureLevel = ''; AssetValue = ''; Device = $null; ActiveAt = (New-Object 'System.Collections.Generic.List[datetime]')
            }
            $rows[$key] = [pscustomobject]@{
                ToolKey = $Tool.Key; Tool = $Tool.Name; Vendor = $Tool.Vendor; Category = $Tool.Category; Device = $DeviceName; DeviceId = $DeviceId; User = ''; Version = ''
                Status = ''; Blocked = ''; Risk = 'None'; Why = ''; FirstSeen = $null; LastSeen = $null; Runs = 0; Sources = (New-Object 'System.Collections.Generic.List[string]')
                Trusted = ''; AutoApprove = ''; Accounts = (New-Object 'System.Collections.Generic.List[string]'); Evidence = $ev; Reasons = @(); Key = $key
            }
        }
        $rows[$key]
    }
    $touch = {
        param($Row, $First, $Last)
        $f = ConvertTo-EndpointTime $First; $l = ConvertTo-EndpointTime $Last
        if ($f -and (-not $Row.FirstSeen -or $f -lt $Row.FirstSeen)) { $Row.FirstSeen = $f }
        if ($l -and (-not $Row.LastSeen -or $l -gt $Row.LastSeen)) { $Row.LastSeen = $l }
    }
    $source = { param($Row, [string]$Name) if (-not $Row.Sources.Contains($Name)) { $Row.Sources.Add($Name) } }
    $account = { param($Row, $Names) foreach ($n in @($Names)) { if ($n -and -not $Row.Accounts.Contains([string]$n)) { $Row.Accounts.Add([string]$n) } } }

    # Defender's own discovery
    foreach ($a in @($Data.Agents)) {
        if ($a.LifecycleStatus -in 'Deleted', 'Uninstalled') { continue }
        $tool = Resolve-EndpointAiTool -DefenderName $a.Name -Process $a.Process
        if (-not $tool) { $tool = New-AiTool -Key ('defender:' + ([string]$a.Name).ToLowerInvariant()) -Name $a.Name -Vendor $a.Vendor -Category 'Local AI agent' -NamePattern '' }
        $row = & $getRow $tool $a.DeviceId $a.Device
        & $source $row 'Defender discovery'
        & $touch $row $a.FirstSeen $a.LastSeen
        if ($a.Version) { $row.Version = [string]$a.Version }
        if ($a.Vendor -and -not $row.Vendor) { $row.Vendor = [string]$a.Vendor }
        $row.Trusted = [string]$a.Trusted; $row.AutoApprove = [string]$a.AutoApprove
        & $account $row @($a.Account)
        foreach ($m in @($a.McpServers | Where-Object { $_ })) { $row.Evidence.RemoteMcps.Add([pscustomobject]@{ Name = [string]$m.name; Type = [string]$m.type; Endpoint = [string]$m.endpoint }) }
        foreach ($m in @($a.LocalMcps | Where-Object { $_ })) {
            $cmd = [string]$m.commandName
            $row.Evidence.LocalMcps.Add([pscustomobject]@{ Name = [string]$m.name; Command = $cmd; Unpinned = [bool]($cmd -match '(?i)(^|[\\/ ])(npx|bunx|uvx|pipx)(\.cmd|\.exe)?($|\s)') })
        }
    }
    # What ran
    foreach ($p in @($Data.Processes)) {
        $tool = Resolve-EndpointAiTool -Process $p.FileName -Path $p.FolderPath
        if (-not $tool) { continue }
        if ($tool.Key -eq 'llama-cpp' -and (@($p.Parents) -join ' ') -match '(?i)ollama') { $tool = @($script:EndpointAiCatalog | Where-Object { $_.Key -eq 'ollama' })[0] }
        $row = & $getRow $tool $p.DeviceId $p.DeviceName
        & $source $row 'Process telemetry'
        & $touch $row $p.FirstSeen $p.LastSeen
        $row.Runs += [int]$p.Runs
        foreach ($slot in @($p.ActiveAt)) { $when = ConvertTo-EndpointTime $slot; if ($when) { $row.Evidence.ActiveAt.Add($when) } }
        & $account $row @($p.Accounts)
        $row.Evidence.Processes.Add([pscustomobject]@{ File = [string]$p.FileName; Path = [string]$p.FolderPath; Runs = [int]$p.Runs; FirstSeen = ConvertTo-EndpointTime $p.FirstSeen; LastSeen = ConvertTo-EndpointTime $p.LastSeen
                                                       Parents = (@($p.Parents | Where-Object { $_ }) -join ', '); Command = Protect-CommandLine ([string]$p.Command) })
        if ($p.FlagCommand -and -not $row.Evidence.Flag) {
            $row.Evidence.Flag = (@($script:EndpointAiApprovalFlags | Where-Object { ([string]$p.FlagCommand).Contains($_) }) | Select-Object -First 1)
        }
    }
    $mcpTool = @($script:EndpointAiCatalog | Where-Object { $_.Key -eq 'mcp-server' })[0]
    foreach ($m in @($Data.Mcp)) {
        $row = & $getRow $mcpTool $m.DeviceId $m.DeviceName
        & $source $row 'Process telemetry'
        & $touch $row $m.FirstSeen $m.LastSeen
        $row.Runs += [int]$m.Runs
        & $account $row @($m.Accounts)
        $cmd = [string]$m.Command
        $row.Evidence.LocalMcps.Add([pscustomobject]@{ Name = [string]$m.FileName; Command = (Protect-CommandLine $cmd); Unpinned = [bool]($cmd -match '(?i)(^|[\\/ ])(npx|bunx|uvx|pipx)(\.cmd|\.exe)?($|\s)') })
        $row.Evidence.Processes.Add([pscustomobject]@{ File = [string]$m.FileName; Path = ''; Runs = [int]$m.Runs; FirstSeen = ConvertTo-EndpointTime $m.FirstSeen; LastSeen = ConvertTo-EndpointTime $m.LastSeen
                                                       Parents = [string]$m.Parent; Command = Protect-CommandLine $cmd })
    }
    # What is installed
    foreach ($s in @($Data.Software)) {
        foreach ($tool in @($script:EndpointAiCatalog | Where-Object { $_.Software.Count -and (@($_.Software | Where-Object { ([string]$s.SoftwareName).ToLowerInvariant().Contains($_) }).Count) })) {
            $row = & $getRow $tool $s.DeviceId $s.DeviceName
            & $source $row 'Software inventory'
            if ($s.SoftwareVersion) { $row.Version = [string]$s.SoftwareVersion }
            $row.Evidence.Software.Add([pscustomobject]@{ Name = [string]$s.SoftwareName; Version = [string]$s.SoftwareVersion; Cves = 0; Critical = 0; High = 0; Example = '' })
            break
        }
    }
    # Rows by device and tools by name, so each vulnerability, connection and listener finds its rows directly
    $byDeviceId = @{}; $byDeviceName = @{}; $toolByName = @{}
    foreach ($row in $rows.Values) {
        foreach ($pair in @(@($byDeviceId, [string]$row.DeviceId), @($byDeviceName, [string]$row.Device))) {
            if (-not $pair[1]) { continue }
            if (-not $pair[0].ContainsKey($pair[1])) { $pair[0][$pair[1]] = New-Object 'System.Collections.Generic.List[object]' }
            $pair[0][$pair[1]].Add($row)
        }
    }
    foreach ($tool in $script:EndpointAiCatalog) { if (-not $toolByName.ContainsKey($tool.Name)) { $toolByName[$tool.Name] = $tool } }
    foreach ($v in @($Data.Vulnerabilities)) {
        $id = [string]$v.DeviceId
        $onDevice = @(@($byDeviceId[$id] | Where-Object { $_ }) + @($byDeviceName[[string]$v.DeviceName] | Where-Object { $_ -and $_.DeviceId -ne $id }))
        foreach ($row in $onDevice) {
            $hit = @($row.Evidence.Software | Where-Object { $_.Name -eq [string]$v.SoftwareName -and $_.Version -eq [string]$v.SoftwareVersion })
            foreach ($h in $hit) { $h.Cves = [int]$v.Cves; $h.Critical = [int]$v.Critical; $h.High = [int]$v.High; $h.Example = [string]$v.Example }
        }
    }
    # What it talked to and listens on: attached to the tools on that device that own the process
    foreach ($n in @($Data.Outbound)) {
        foreach ($row in @($byDeviceId[[string]$n.DeviceId] | Where-Object { $_ })) {
            $tool = $toolByName[[string]$row.Tool]
            if ($tool -and $n.Process -and @($tool.Processes) -contains ([string]$n.Process).ToLowerInvariant()) {
                $row.Evidence.Hosts.Add([pscustomobject]@{ Process = [string]$n.Process; Host = [string]$n.Host; Hits = [int]$n.Hits; LastSeen = ConvertTo-EndpointTime $n.LastSeen })
                & $touch $row $null $n.LastSeen
            }
        }
    }
    $loopback = @('127.0.0.1', '::1', '')
    foreach ($n in @($Data.Listening)) {
        foreach ($row in @($byDeviceId[[string]$n.DeviceId] | Where-Object { $_ })) {
            $tool = $toolByName[[string]$row.Tool]
            $owns = $tool -and $n.Process -and @($tool.Processes) -contains ([string]$n.Process).ToLowerInvariant()
            $aiPort = @($script:EndpointAiPorts) -contains [int]$n.LocalPort -and $tool -and $tool.Category -eq 'Local model runtime'
            if ($owns -or $aiPort) {
                $ip = [string]$n.LocalIP
                $exposed = ($loopback -notcontains $ip) -and ($ip -notmatch '^127\.') -and ($ip -ne '::1')
                $row.Evidence.Listeners.Add([pscustomobject]@{ Process = [string]$n.Process; Ip = $ip; Port = [int]$n.LocalPort; Exposed = $exposed; Hits = [int]$n.Hits; LastSeen = ConvertTo-EndpointTime $n.LastSeen })
            }
        }
    }
    # Files written
    foreach ($f in @($Data.Files)) {
        $pseudoKey = if ($f.Kind -eq 'Model file') { 'model-files' } else { 'mcp-config' }
        $tool = @($script:EndpointAiCatalog | Where-Object { $_.Key -eq $pseudoKey })[0]
        $row = & $getRow $tool $f.DeviceId $f.DeviceName
        & $source $row 'File telemetry'
        & $touch $row $null $f.LastSeen
        $row.Evidence.Files.Add([pscustomobject]@{ Kind = [string]$f.Kind; Files = [int]$f.Files; Example = [string]$f.Example; LastSeen = ConvertTo-EndpointTime $f.LastSeen })
    }
    # Device context and alerts (alerts name the device, not a process)
    $approved = @($Sanctioned | Where-Object { $_ })
    $alertsByDevice = @{}
    foreach ($a in @($Data.Alerts)) {
        $k = ([string]$a.DeviceName).ToLowerInvariant()
        if (-not $alertsByDevice.ContainsKey($k)) { $alertsByDevice[$k] = New-Object 'System.Collections.Generic.Dictionary[string,object]' }
        $alertsByDevice[$k][[string]$a.AlertId] = [pscustomobject]@{ Time = ConvertTo-EndpointTime $a.Timestamp; Title = [string]$a.Title; Severity = [string]$a.Severity; Source = [string]$a.DetectionSource
                                                                    AiRelated = [bool]([string]$a.Title -match $script:EndpointAiAlertPattern) }
    }
    foreach ($row in @($rows.Values)) {
        $info = $deviceInfo[[string]$row.DeviceId]
        if ($info) {
            $row.Evidence.Device = $info; $row.Evidence.ExposureLevel = [string]$info.ExposureLevel; $row.Evidence.AssetValue = [string]$info.AssetValue
            if ($info.DeviceName) { $row.Device = [string]$info.DeviceName }
        }
        $k = ([string]$row.Device).ToLowerInvariant()
        if ($alertsByDevice.ContainsKey($k)) {
            foreach ($al in $alertsByDevice[$k].Values) {
                $near = $false
                if ($al.Time) { foreach ($slot in $row.Evidence.ActiveAt) { if ($al.Time -ge $slot.AddMinutes(-15) -and $al.Time -le $slot.AddMinutes(25)) { $near = $true; break } } }
                $row.Evidence.Alerts.Add([pscustomobject]@{ Time = $al.Time; Title = $al.Title; Severity = $al.Severity; Source = $al.Source; AiRelated = $al.AiRelated; Near = $near })
            }
        }
        $row.User = ($row.Accounts.ToArray() -join ', ')
        $row.Status = if (-not $approved.Count) { 'Unreviewed' }
                      elseif (@($approved | Where-Object { ($row.Tool -like "*$_*") -or ($row.Vendor -like "*$_*") }).Count) { 'Sanctioned' }
                      else { 'Unsanctioned' }
        $row.Blocked = if (Test-LocalAgentBlockActive -Blocks $Blocks -RuleId (Get-LocalAgentBlockId -ToolKey $row.ToolKey -DeviceId $row.DeviceId)) { 'Blocked' } else { '' }
        $risk = Get-EndpointAiRisk $row
        $row.Risk = $risk.Level; $row.Reasons = $risk.Reasons
        $row.Why = (@($risk.Reasons | Select-Object -First 3 | ForEach-Object { $_.Short }) -join '; ')
        $row.Sources = ($row.Sources.ToArray() -join ', ')
    }
    @($rows.Values | Sort-Object @{ e = { -(Get-SevRank $_.Risk) } }, @{ e = { $_.LastSeen }; Descending = $true }, Tool)
}

# The rows of a query that unions several result sets, by the set each row names in its Set column. Every named set is
# returned, empty when no row names it, and rows keep their order within a set.
function Split-HuntingSets {
    param([object[]]$Rows, [string[]]$Names)
    $lists = @{}
    foreach ($n in $Names) { $lists[$n] = [System.Collections.Generic.List[object]]::new() }
    foreach ($r in $Rows) { $list = $lists[[string]$r.Set]; if ($null -ne $list) { $list.Add($r) } }
    $out = @{}
    foreach ($n in $Names) { $out[$n] = $lists[$n].ToArray() }
    $out
}

# Everything for the window and the command: read the data, then build the rows.
function Get-EndpointAiData {
    param([ValidateRange(1, 30)][int]$Days = 30, [string[]]$Sanctioned = @(), [scriptblock]$OnStatus)
    $say = { param($m) if ($OnStatus) { & $OnStatus $m } }
    $hint = 'Endpoint AI needs Advanced Hunting (ThreatHunting.Read.All) and devices onboarded to Microsoft Defender for Endpoint.'
    $q = Get-EndpointAiQueries -Days $Days
    $data = @{}
    $steps = [ordered]@{ Agents = 'Defender local agent discovery'; Processes = 'process activity and MCP servers'; Network = 'network connections and listening ports'
                         Files = 'model and MCP files'; Software = 'installed software'; Vulnerabilities = 'vulnerabilities'; Coverage = 'device coverage' }
    $sets = @{ Processes = @('Processes', 'Mcp'); Network = @('Outbound', 'Listening') }
    $i = 0
    foreach ($name in $steps.Keys) {
        $i++
        & $say ("Reading {0} ({1} of {2})..." -f $steps[$name], $i, ($steps.Count + 2))
        $result = @(Invoke-HuntingQuery -Query $q[$name] -Hint $hint)
        if ($sets.ContainsKey($name)) { $split = Split-HuntingSets -Rows $result -Names $sets[$name]; foreach ($set in $split.Keys) { $data[$set] = $split[$set] } }
        else { $data[$name] = $result }
    }
    $names = @(@($data.Processes + $data.Outbound + $data.Listening + $data.Software + $data.Agents | ForEach-Object { if ($_.DeviceName) { $_.DeviceName } else { $_.Device } }) | Where-Object { $_ } | Get-Distinct)
    $ids = @(@($data.Processes + $data.Outbound + $data.Listening + $data.Software + $data.Files + $data.Mcp + $data.Agents | ForEach-Object { $_.DeviceId }) | Where-Object { $_ } | Get-Distinct)
    & $say ("Reading alerts on {0} device(s) ({1} of {2})..." -f $names.Count, ($steps.Count + 1), ($steps.Count + 2))
    $data.Alerts = if ($names.Count) { @(Invoke-HuntingQuery -Query (Get-EndpointAiAlertQuery -Days $Days -DeviceNames $names) -Hint $hint) } else { @() }
    & $say ("Reading device details ({0} of {1})..." -f ($steps.Count + 2), ($steps.Count + 2))
    $data.Devices = if ($ids.Count) { @(Invoke-HuntingQuery -Query (Get-EndpointAiDeviceQuery -DeviceIds $ids) -Hint $hint) } else { @() }
    # Which rows this tool has blocked. Only read when the permission is already held, so looking never prompts.
    $blocks = @{}
    if ((Test-GraphScope 'CustomDetection.ReadWrite.All') -or (Test-GraphScope 'CustomDetection.Read.All')) { try { $blocks = Get-LocalAgentBlocks } catch { Write-Verbose $_.Exception.Message } }
    $cover = @{}; foreach ($c in $data.Coverage) { $cover[[string]$c.OnboardingStatus] = [int]$c.Devices }
    $removed = @($data.Agents | Where-Object { $_.LifecycleStatus -in 'Deleted', 'Uninstalled' }).Count
    [pscustomobject]@{
        Days = $Days; Rows = @(New-EndpointAiRows -Data $data -Sanctioned $Sanctioned -Blocks $blocks); Coverage = $cover; RemovedAgents = $removed
        Devices = $data.Devices
    }
}

function Show-EndpointAiTable {
    param([object[]]$Rows)
    $Rows | Select-Object @{ n = 'tool'; e = { $_.Tool } }, @{ n = 'category'; e = { $_.Category } }, @{ n = 'device'; e = { $_.Device } }, @{ n = 'user'; e = { $_.User } },
        @{ n = 'risk'; e = { $_.Risk } }, @{ n = 'status'; e = { $_.Status } }, @{ n = 'blocked'; e = { $_.Blocked } }, @{ n = 'lastSeen'; e = { Format-When $_.LastSeen } },
        @{ n = 'why'; e = { $_.Why } } | Format-Table -AutoSize -Wrap | Out-Host
}

# The evidence behind one row as Section / Item / Info lines, for the command and the window.
function Get-EndpointAiDetailRows {
    param([object]$Row)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Section, [string]$Item, [string]$Info) $out.Add([pscustomobject]@{ Section = $Section; Item = $Item; Info = $Info }) }
    $e = $Row.Evidence
    & $add 'Overview' 'Tool' ("{0} ({1}, {2})" -f $Row.Tool, $Row.Vendor, $Row.Category)
    & $add 'Overview' 'Device' $Row.Device
    if ($Row.User) { & $add 'Overview' 'Users' $Row.User }
    if ($Row.Version) { & $add 'Overview' 'Version' $Row.Version }
    & $add 'Overview' 'Status' $Row.Status
    if ($Row.Blocked) { & $add 'Overview' 'Block' 'A Defender rule stops and quarantines its files on this device each time they appear.' }
    & $add 'Overview' 'Seen by' $Row.Sources
    & $add 'Overview' 'First / last seen' ("{0}  /  {1}" -f (Format-When $Row.FirstSeen), (Format-When $Row.LastSeen))
    if ($Row.Runs) { & $add 'Overview' 'Process starts' ([string]$Row.Runs) }
    if ($Row.Trusted) { & $add 'Overview' 'Host process trusted' $Row.Trusted }
    if ($Row.AutoApprove) { & $add 'Overview' 'Approves its own actions' $Row.AutoApprove }
    foreach ($r in @($Row.Reasons)) { & $add 'Risk' $r.Level $r.Text }
    if (-not @($Row.Reasons).Count) { & $add 'Risk' 'None' 'No risk indicators found.' }
    foreach ($p in @($e.Processes | Sort-Object Runs -Descending)) {
        & $add 'Processes' $p.File ("{0} start{1}, last {2}. From {3}. Started by {4}. {5}" -f $p.Runs, $(if ($p.Runs -ne 1) { 's' }), (Format-When $p.LastSeen), $p.Path, $p.Parents, $p.Command)
    }
    $named = @($e.Hosts | Where-Object { $_.Host -notmatch '^[\d.:a-fA-F]+$' -or $_.Host -match '[g-zG-Z]' } | Sort-Object Hits -Descending)
    $bare = @($e.Hosts | Where-Object { $named -notcontains $_ })
    foreach ($h in ($named | Select-Object -First 20)) { & $add 'Network' $h.Host ("{0} connection{1} by {2}, last {3}" -f $h.Hits, $(if ($h.Hits -ne 1) { 's' }), $h.Process, (Format-When $h.LastSeen)) }
    if ($bare.Count) { & $add 'Network' 'IP addresses without a name' ("{0} address{1}, {2} connection{3}, for example {4}" -f $bare.Count, $(if ($bare.Count -ne 1) { 'es' }), (($bare | Measure-Object Hits -Sum).Sum), $(if ((($bare | Measure-Object Hits -Sum).Sum) -ne 1) { 's' }), $bare[0].Host) }
    foreach ($l in @($e.Listeners | Sort-Object Exposed, Port -Descending | Select-Object -First 15)) {
        & $add 'Listening' ("{0}:{1}" -f $l.Ip, $l.Port) ("{0}. {1} time{2} by {3}, last {4}" -f $(if ($l.Exposed) { 'Reachable from other machines' } else { 'This device only' }), $l.Hits, $(if ($l.Hits -ne 1) { 's' }), $l.Process, (Format-When $l.LastSeen))
    }
    foreach ($m in $e.RemoteMcps) { & $add 'MCP servers' $m.Name ("Remote ({0}) {1}" -f $m.Type, $m.Endpoint) }
    foreach ($m in $e.LocalMcps) { & $add 'MCP servers' $m.Name ("Local. {0}{1}" -f $m.Command, $(if ($m.Unpinned) { '  (fetches code through a package runner)' } else { '' })) }
    foreach ($f in $e.Files) { & $add 'Files' $f.Kind ("{0} file(s), last {1}. For example {2}" -f $f.Files, (Format-When $f.LastSeen), $f.Example) }
    foreach ($s in $e.Software) {
        & $add 'Software' ("{0} {1}" -f $s.Name, $s.Version) $(if ($s.Cves) { "{0} vulnerabilit{1}: {2} critical, {3} high. For example {4}" -f $s.Cves, $(if ($s.Cves -eq 1) { 'y' } else { 'ies' }), $s.Critical, $s.High, $s.Example } else { 'No known vulnerabilities' })
    }
    foreach ($a in @($e.Alerts | Sort-Object Time -Descending | Select-Object -First 15)) {
        & $add 'Device alerts' $a.Title ("{0}{1}{2}, {3}, {4}" -f $a.Severity, $(if ($a.AiRelated) { ', AI-related' } else { '' }), $(if ($a.Near) { ', within 15 minutes of this tool''s activity' } else { ', same device, not near this tool' }), (Format-When $a.Time), $a.Source)
    }
    if ($e.Device) {
        $d = $e.Device
        & $add 'Device' $Row.Device ("{0}, {1}, {2}. Exposure {3}, asset value {4}." -f $d.OSPlatform, $d.DeviceType, $d.OnboardingStatus, $d.ExposureLevel, $d.AssetValue)
    }
    $out.ToArray()
}

# ---------------------------------------------------------------------------------------------
# Block a local AI agent on one device. Microsoft's own block (Shadow AI in the admin center) covers only OpenClaw, Node.js-based
# agents and VS Code extensions, and acts through Intune. This uses a Defender custom detection rule instead: the rule matches
# the tool's files on that device and stops and quarantines them each time they appear.
# Deleting the rule stops further quarantines. Files already quarantined stay quarantined until restored in Microsoft Defender.
# ---------------------------------------------------------------------------------------------
$script:DetectionRuleBase = 'https://graph.microsoft.com/v1.0/security/rules/detectionRules'
$script:BlockRulePrefix = 'a365ba-block-'
# Rows that are not programs of their own: blocking them would mean blocking node, python or a data file.
$script:NotBlockable = @('mcp-server', 'mcp-config', 'model-files')

function Get-LocalAgentBlockName {
    param([object]$Row)
    'Agent365 Bulk Actions: block {0} on {1}' -f $Row.Tool, $Row.Device
}

function Get-LocalAgentBlockId {
    param([string]$ToolKey, [string]$DeviceId)
    $k = ($ToolKey.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    $d = ($DeviceId.ToLowerInvariant() -replace '[^a-z0-9]', '')
    if ($d.Length -gt 12) { $d = $d.Substring(0, 12) }
    '{0}{1}-{2}' -f $script:BlockRulePrefix, $k, $d
}

# A literal for the service's regular expressions, which reject an escaped space.
function ConvertTo-Re2Literal {
    param([string]$Text)
    $Text -replace '([\\.+*?()|\[\]{}^$])', '\$1'
}

# A pattern for one file path in which any version folder (Claude_1.52.3.0_x64, 1.0.87) matches whatever version it is.
function ConvertTo-PathRegex {
    param([string]$Path)
    $parts = foreach ($segment in ($Path -split '\\')) {
        if ($segment -match '^(?<pre>[^\d]*?)(?<ver>\d+(\.\d+)+.*)$') { (ConvertTo-Re2Literal $Matches['pre']) + '[^\\]+' }
        else { ConvertTo-Re2Literal $segment }
    }
    $parts -join '\\'
}

# A path as people read it: any version folder shows as <version>, which is what the rule matches.
function ConvertTo-PathDisplay {
    param([string]$Path)
    (($Path -split '\\') | ForEach-Object { if ($_ -match '^(?<pre>[^\d]*?)(?<ver>\d+(\.\d+)+.*)$') { $Matches['pre'] + '<version>' } else { $_ } }) -join '\'
}

# Files the rule would match. Windows and Microsoft's own app packages are never included. -Raw gives the paths as seen, not the readable form.
function Get-LocalAgentBlockPaths {
    param([object]$Row, [switch]$Raw)
    $paths = @($Row.Evidence.Processes | Where-Object { $_.Path -and $_.Path -notmatch '(?i)^[a-z]:\\windows\\' -and $_.Path -notmatch '(?i)\\WindowsApps\\Microsoft\.' } | ForEach-Object { $_.Path })
    if ($Raw) { @($paths | Get-Distinct) } else { @($paths | ForEach-Object { ConvertTo-PathDisplay $_ } | Get-Distinct) }
}

# Why a row cannot be blocked, or an empty string when it can.
function Test-LocalAgentBlockable {
    param([object]$Row)
    if (-not $Row.DeviceId) { return 'Defender gave no device id for it.' }
    if ($script:NotBlockable -contains $Row.ToolKey) { return 'It is not a program of its own. Block the agent that uses it instead.' }
    if (@($Row.Evidence.Processes | Where-Object { $_.Path }).Count -eq 0) { return 'No program file was seen in this period, so there is nothing to match.' }
    if ((Get-LocalAgentBlockPaths -Row $Row -Raw).Count -eq 0) { return 'Its files are in the Windows folder or in one of Microsoft''s own app packages, which are protected. Manage those with Intune or the admin center.' }
    ''
}

# A caution that does not stop the block: files in the Microsoft Store folder are protected, so quarantine may not work.
function Get-LocalAgentBlockWarning {
    param([object]$Row)
    if (@(Get-LocalAgentBlockPaths -Row $Row -Raw | Where-Object { $_ -match '(?i)\\WindowsApps\\' }).Count) {
        'Installed from the Microsoft Store. Defender may not be able to quarantine files in that protected folder, so the block might not take effect. Check the device after the rule has run.'
    } else { '' }
}
# The hunting query the rule runs: that device, and only the files this tool was seen running from.
function New-LocalAgentBlockQuery {
    param([object]$Row)
    if ([string]$Row.DeviceId -notmatch '^[\w-]+$') { throw "Unexpected Defender device id: $($Row.DeviceId)" }
    $patterns = @(Get-LocalAgentBlockPaths -Row $Row -Raw | ForEach-Object { ConvertTo-PathRegex $_ } | Get-Distinct)
    $regex = ('(?i)^(' + ($patterns -join '|') + ')$') -replace '"', '""'
@"
DeviceProcessEvents
| where DeviceId == "$($Row.DeviceId)"
| where FolderPath matches regex @"$regex"
| project Timestamp, ReportId, DeviceId, DeviceName, FileName, FolderPath, SHA1, SHA256, ProcessCommandLine
"@
}

function New-LocalAgentBlockRule {
    param([object]$Row, [string]$Operator)
    $name = Get-LocalAgentBlockName $Row
    @{
        '@odata.type'   = '#microsoft.graph.security.detectionRule'
        id              = Get-LocalAgentBlockId -ToolKey $Row.ToolKey -DeviceId $Row.DeviceId
        displayName     = $name
        description     = ("Created by Agent365-Bulk-Actions ({0}, {1}). Stops and quarantines the files of {2} on {3} each time they appear. Delete this rule to stop. Files already quarantined stay quarantined until restored in Microsoft Defender." -f $Operator, (Get-Date -Format 'yyyy-MM-dd'), $Row.Tool, $Row.Device)
        status          = 'enabled'
        queryCondition  = @{ queryText = (New-LocalAgentBlockQuery $Row) }
        schedule        = @{ frequency = 'PT1H' }
        detectionAction = @{
            alertTemplate    = @{
                title              = ('Local AI agent blocked: {0}' -f $Row.Tool)
                description        = ('{0} ran on {1}. Agent365-Bulk-Actions asked Microsoft Defender to stop and quarantine its files on that device.' -f $Row.Tool, $Row.Device)
                severity           = 'informational'
                recommendedActions = ('To allow it again, delete the detection rule "{0}" and restore the quarantined files in Microsoft Defender.' -f $name)
                entityMappings     = @{
                    hosts = @(@{ deviceIdColumn = 'DeviceId'; nameColumn = 'DeviceName' })
                    files = @(@{ nameColumn = 'FileName'; sha1Column = 'SHA1'; sha256Column = 'SHA256' })
                }
            }
            automatedActions = @{
                stopAndQuarantineFiles = @(@{ '@odata.type' = '#microsoft.graph.security.stopAndQuarantineFileAction'; deviceIdColumn = 'DeviceId'; sha1Column = 'SHA1' })
            }
        }
    }
}

# The block rules this tool created, by rule id.
function Get-LocalAgentBlocks {
    $rules = @{}
    foreach ($r in (Get-GraphAll -Uri $script:DetectionRuleBase)) { if ([string]$r.id -like "$script:BlockRulePrefix*") { $rules[[string]$r.id] = $r } }
    $rules
}

# Rules this session just deleted. The service accepts a delete at once but its list keeps showing the rule for a long while,
# so a rule listed here is treated as gone whatever the list says.
$script:RecentlyUnblocked = @{}

function Test-LocalAgentBlockActive {
    param([hashtable]$Blocks, [string]$RuleId)
    $r = $Blocks[$RuleId]
    [bool]($r -and ([string]$r.status -ne 'disabled') -and -not $script:RecentlyUnblocked.ContainsKey($RuleId))
}

# Create one block rule per row. A row that cannot be blocked, or is already blocked, is skipped and says why. A rule that exists
# but is disabled is switched back on with an update that sends the whole rule.
function Invoke-LocalAgentBlock {
    param([object[]]$Rows, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $existing = Get-LocalAgentBlocks
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $skip = 0; $fail = 0
    Write-Host ("`nBlock {0} local AI agent(s):" -f @($Rows).Count) -ForegroundColor Cyan
    foreach ($row in @($Rows)) {
        $id = Get-LocalAgentBlockId -ToolKey $row.ToolKey -DeviceId $row.DeviceId
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'blocklocalagent'
            Tool = $row.Tool; Device = $row.Device; DeviceId = $row.DeviceId; RuleId = $id; Files = ((Get-LocalAgentBlockPaths $row) -join '; '); Result = ''; Error = ''
        }
        $why = Test-LocalAgentBlockable $row
        if ($why) { Write-Host ("  SKIP {0} on {1}: {2}" -f $row.Tool, $row.Device, $why) -ForegroundColor DarkGray; $rec.Result = 'Skipped'; $rec.Error = $why; $skip++ }
        elseif (Test-LocalAgentBlockActive -Blocks $existing -RuleId $id) { Write-Host ("  SKIP {0} on {1}: already blocked" -f $row.Tool, $row.Device) -ForegroundColor DarkGray; $rec.Result = 'Skipped'; $rec.Error = 'Already blocked.'; $skip++ }
        elseif (-not (Test-Proceed ("{0} on {1}" -f $row.Tool, $row.Device) 'Block local AI agent')) { $rec.Result = 'WhatIf' }
        else {
            try {
                $body = New-LocalAgentBlockRule -Row $row -Operator $who | ConvertTo-Json -Depth 12
                $uri = '{0}/{1}' -f $script:DetectionRuleBase, [uri]::EscapeDataString($id)
                $listed = $existing.ContainsKey($id) -and -not $script:RecentlyUnblocked.ContainsKey($id)
                try {
                    if ($listed) { Invoke-Graph -Method PATCH -Uri $uri -Body $body -ContentType 'application/json' | Out-Null }
                    else { Invoke-Graph -Method POST -Uri $script:DetectionRuleBase -Body $body -ContentType 'application/json' | Out-Null }
                } catch {
                    # The service still has a rule the list did not show: update it instead.
                    if (-not $listed -and $_.Exception.Message -match '(?i)already|exist|conflict|duplicate') { Invoke-Graph -Method PATCH -Uri $uri -Body $body -ContentType 'application/json' | Out-Null } else { throw }
                }
                $script:RecentlyUnblocked.Remove($id)
                Write-Host ("  OK   {0} on {1}  (rule {2})" -f $row.Tool, $row.Device, $id) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            } catch {
                $msg = $_.Exception.Message
                if ($msg -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $msg += ' (this needs the CustomDetection.ReadWrite.All permission and a Defender role that can manage custom detections and remediate files, such as Security Administrator)' }
                Write-Host ("  FAIL {0} on {1}: {2}" -f $row.Tool, $row.Device, $msg) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $msg; $fail++
            }
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Done: {0} blocked, {1} skipped, {2} failed." -f $ok, $skip, $fail) -ForegroundColor Cyan
    if ($ok) { Write-Host 'Defender runs the rule when it is created and then every hour, and stops and quarantines the files each time it finds them. Delete the rule (-UnblockLocalAgent or -Undo) to stop; files already quarantined stay quarantined until restored in Microsoft Defender.' -ForegroundColor Yellow }
    Export-ActionLog -Records $log.ToArray()
    if ($PassThru) { $log.ToArray() }
}

# Delete block rules. A rule the service no longer knows counts as removed. Quarantined files are not restored.
function Invoke-LocalAgentUnblock {
    param([object[]]$Rules, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $fail = 0
    foreach ($rule in @($Rules)) {
        $rec = [ordered]@{ Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'unblocklocalagent'; Rule = [string]$rule.displayName; RuleId = [string]$rule.id; Result = ''; Error = '' }
        if (-not (Test-Proceed ([string]$rule.displayName) 'Remove block')) { $rec.Result = 'WhatIf' }
        else {
            try {
                try { Invoke-Graph -Method DELETE -Uri ("{0}/{1}" -f $script:DetectionRuleBase, [uri]::EscapeDataString([string]$rule.id)) | Out-Null }
                catch { if ($_.Exception.Message -match '(?i)NotFound|not found|404') { $rec.Error = 'The service no longer had the rule.' } else { throw } }
                $script:RecentlyUnblocked[[string]$rule.id] = Get-Date
                Write-Host ("  OK   removed {0}" -f $rule.displayName) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            } catch {
                Write-Host ("  FAIL {0}: {1}" -f $rule.displayName, $_.Exception.Message) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
            }
        }
        $log.Add([pscustomobject]$rec)
    }
    Write-Host ("Done: {0} removed, {1} failed. Files Defender already quarantined stay quarantined until restored in Microsoft Defender. The rule list in Defender can keep showing a deleted rule for several minutes." -f $ok, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log.ToArray()
    if ($PassThru) { $log.ToArray() }
}

# ---------------------------------------------------------------------------------------------
# Does Conditional Access protect an agent? A policy only reaches a token whose subject it targets, so the answer is per flow:
#   As itself (app-only): the agent identity is the subject, and policies on agent identities apply.
#   For a user (on-behalf-of): the user is the subject. Policies on users apply and policies on agent identities are never evaluated.
#     A user policy can be narrowed to agent-assisted flows, or name the agent as the resource to stop users reaching it.
#   With its own user account: that account is the subject. Only policies on agent users apply; "All users" does not include it.
# A policy's settings say what it is meant to do, not what it does, so each verdict rests on Entra's What If evaluator for the resources
# the agent really calls and on real sign-ins: denials and, with AuditLog.Read.All, the policy behind each one. Read-only. Beta only.
# ---------------------------------------------------------------------------------------------
$script:CaPolicyBase = 'https://graph.microsoft.com/beta/identity/conditionalAccess/policies'
$script:CaEvidenceDays = 30
$script:GraphAppId = '00000003-0000-0000-c000-000000000000'
# The token exchange step of every agent flow. Conditional Access does not apply to it, so a token for it says nothing about a policy.
$script:TokenExchangeAppId = 'fb60f99c-7a34-4190-8149-302f77469936'

# The kind of agent decides which tokens it can have and where Conditional Access reaches it. It comes from the catalog entry.
function Get-AgentKind {
    param([object]$Package)
    $platform = [string]$Package.platform
    $elements = @($Package.elementTypes | ForEach-Object { [string]$_ })
    if ($elements -contains 'AgenticUserTemplates') { 'Agent user template' }
    elseif ($platform -eq 'Copilot Studio') { 'Copilot Studio' }
    elseif ($platform -eq 'Foundry') { 'Foundry' }
    elseif ($Package.agentIdentityId) { 'Custom' }
    elseif ($platform -in 'Microsoft 365 Copilot Agent Builder', 'SharePoint' -or $elements -contains 'DeclarativeCopilots') { 'Declarative' }
    else { 'Other' }
}

$script:AgentKindNotes = @{
    'Copilot Studio'   = 'Copilot Studio. A policy on its identity applies only when it runs in Teams. In other channels its connectors use the person''s or the maker''s credentials; restrict maker credentials in the Power Platform admin center.'
    'Foundry'          = 'Foundry. A policy on its identity reaches only tools that sign in as the agent. No policy reaches a tool on an API key or the project''s managed identity, and when Foundry rather than the agent acts for a person, only that person''s policies apply.'
    'Custom'           = 'Custom or SDK agent. Acting as itself, for a person and with its own user account each need their own policy.'
    'Own user account' = 'An agent with its own user account, made from a template. The catalog does not link it to its identity. Only a policy that targets agent users reaches that account.'
}

# Copilot Studio uses the agent's own token only when the agent runs in Teams, so a block on its identity holds there and nowhere else.
function Limit-AsItselfByKind {
    param([object]$Flow, [string]$Kind)
    if ($Kind -ne 'Copilot Studio' -or -not $Flow.Grade) { return $Flow }
    $grade = if ($Flow.Grade -in 'Would block', 'Proven') { 'Partly' } else { $Flow.Grade }
    [pscustomobject]@{ Flow = $Flow.Flow; Used = $Flow.Used; Grade = $grade; Text = 'Teams only: Copilot Studio uses the agent identity only when the agent runs in Teams. ' + $Flow.Text }
}

# One policy in the few fields that decide whether it applies to an agent.
function ConvertTo-AgentCaPolicy {
    param([object]$Raw)
    $c = $Raw.conditions
    $ca = $c.clientApplications
    $apps = $c.applications
    $include = @($ca.includeAgentIdServicePrincipals | Where-Object { $_ })
    $exclude = @(@($ca.excludeAgentIdServicePrincipals) + @($ca.excludeServicePrincipals) | Where-Object { $_ })
    $filter = $ca.agentIdServicePrincipalFilter
    $resources = @($apps.includeApplications | Where-Object { $_ })
    # "All agent resources" covers tokens requested for an agent, not what agents call, such as Microsoft Graph or an MCP server.
    $scope = if ($resources -contains 'All') { 'All resources' }
             elseif ($resources -contains 'AllAgentIdResources') { 'Agents only' }
             elseif (@($resources | Where-Object { $_ -ne 'None' }).Count) { 'Specific resources' }
             elseif ($apps.applicationFilter) { 'Resources by attribute' }
             else { 'None' }
    $users = @($c.users.includeUsers | Where-Object { $_ })
    $agentUsers = @($c.agents.includeAgentUsers | Where-Object { $_ })
    [pscustomobject]@{
        Id = [string]$Raw.id; Name = [string]$Raw.displayName; State = [string]$Raw.state
        TargetsAgentIdentities = [bool]($include.Count -gt 0 -or $filter)
        TargetsAgentUsers = [bool]($agentUsers.Count -or $c.agents.agentFilter -or $users -contains 'AllAgentIdUsers')
        AllAgents = [bool]($include -contains 'All'); IncludeIds = $include; ExcludeIds = $exclude
        Filter = $(if ($filter) { [string]$filter.rule } else { '' }); FilterMode = $(if ($filter) { [string]$filter.mode } else { '' })
        AllAgentUsers = [bool]($agentUsers -contains 'All' -or $users -contains 'AllAgentIdUsers')
        IncludeAgentUsers = $agentUsers; ExcludeAgentUsers = @($c.agents.excludeAgentUsers | Where-Object { $_ })
        AgentUserFilter = $(if ($c.agents.agentFilter) { [string]$c.agents.agentFilter.rule } else { '' })
        TargetsUsers = [bool](@($users | Where-Object { $_ -notin 'None', 'AllAgentIdUsers' }).Count -or @($c.users.includeGroups | Where-Object { $_ }).Count -or @($c.users.includeRoles | Where-Object { $_ }).Count)
        NamedUsers = @($users | Where-Object { $_ -notin 'None', 'All', 'AllAgentIdUsers', 'GuestsOrExternalUsers' })
        AllUsers = [bool]($users -contains 'All')
        UserRiskLevels = @($c.userRiskLevels | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        AgentAssisted = [bool](@($c.agentContext.includeAgentContexts) -contains 'allAgentAssistedFlows')
        SessionRiskLevels = @($c.agentSessionRiskLevels | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        RiskLevels = @($c.agentIdRiskLevels | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        ResourceScope = $scope; Resources = $resources
        Blocks = [bool](@($Raw.grantControls.builtInControls) -contains 'block')
    }
}

function Get-AgentCaPolicies {
    @(Get-CaPoliciesRaw | ForEach-Object { ConvertTo-AgentCaPolicy $_ })
}

# Is this agent among the agents the policy targets? Ids holds every id the agent can be known by: its identity, its app id, its
# blueprint and the blueprint's principal.
function Test-AgentCaTarget {
    param([object]$Policy, [string[]]$Ids)
    $mine = @($Ids | Where-Object { $_ })
    $r = { param($result, $why) [pscustomobject]@{ Result = $result; Why = $why } }
    if (-not $Policy.TargetsAgentIdentities) { return (& $r 'No' 'It does not target agent identities.') }
    if (@($Policy.ExcludeIds | Where-Object { $mine -contains $_ }).Count) { return (& $r 'No' 'The agent is excluded by name.') }
    if ($Policy.AllAgents) {
        if ($Policy.Filter -and $Policy.FilterMode -eq 'exclude') { return (& $r 'Maybe' ("All agent identities except those matching an attribute rule: {0}" -f $Policy.Filter)) }
        return (& $r 'Yes' 'All agent identities.')
    }
    if (@($Policy.IncludeIds | Where-Object { $mine -contains $_ }).Count) { return (& $r 'Yes' 'The agent, or its blueprint, is named in the policy.') }
    if ($Policy.Filter -and $Policy.FilterMode -eq 'include') { return (& $r 'Maybe' ("Agents whose attributes match: {0}" -f $Policy.Filter)) }
    & $r 'No' 'The agent is not among the agents it targets.'
}

# Is this agent user account among the accounts the policy targets? Naming it under Users does not count: Entra does not apply those
# policies to agent user accounts.
function Test-AgentUserCaTarget {
    param([object]$Policy, [string]$UserId)
    if (-not $Policy.TargetsAgentUsers -or $Policy.ExcludeAgentUsers -contains $UserId) { return 'No' }
    if ($Policy.AllAgentUsers -or $Policy.IncludeAgentUsers -contains $UserId) { return 'Yes' }
    if ($Policy.AgentUserFilter) { return 'Maybe' }
    'No'
}

# What the policies say about one agent acting as itself, and one verdict: the settings alone, before What If and sign-ins. RiskLevel is
# the agent's current Entra risk level (none when Entra has not flagged it).
function Get-AgentCaCoverage {
    param([string]$Agent, [string[]]$Ids, [object[]]$Policies, [string]$RiskLevel = 'none')
    $level = if ($RiskLevel) { $RiskLevel.ToLowerInvariant() } else { 'none' }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($p in @($Policies)) {
        $t = Test-AgentCaTarget -Policy $p -Ids $Ids
        if ($t.Result -eq 'No') { continue }
        $enforced = $p.State -eq 'enabled'
        $reportOnly = $p.State -eq 'enabledForReportingButNotEnforced'
        $narrow = $p.ResourceScope -in 'None', 'Specific resources', 'Agents only'
        $rows.Add([pscustomobject]@{
            Policy = $p.Name; State = $p.State; Applies = $t.Result; Why = $t.Why; Blocks = $p.Blocks
            RiskLevels = $(if ($p.RiskLevels.Count) { $p.RiskLevels -join ', ' } else { 'any risk level' }); Resources = $p.ResourceScope
            AtHigh = [bool](-not $p.RiskLevels.Count -or $p.RiskLevels -contains 'high')
            AtCurrent = [bool](-not $p.RiskLevels.Count -or $p.RiskLevels -contains $level)
            Enforced = $enforced; ReportOnly = $reportOnly; NoEffect = [bool]($enforced -and $p.Blocks -and $p.ResourceScope -eq 'None')
            Live = [bool]($enforced -and $p.Blocks -and -not $narrow); AgentsOnly = [bool]($enforced -and $p.Blocks -and $p.ResourceScope -eq 'Agents only')
            Partial = [bool]($p.ResourceScope -in 'Specific resources', 'Agents only')
        })
    }
    $names = { param($set) (@($set | ForEach-Object { $_.Policy }) -join '; ') }
    $yes = @($rows | Where-Object { $_.Applies -eq 'Yes' })
    $blocksHigh = @($yes | Where-Object { $_.Live -and $_.AtHigh })
    $blocksNow = @($yes | Where-Object { $_.Live -and $_.AtCurrent -and ($level -ne 'none' -or $_.RiskLevels -eq 'any risk level') })
    $reportHigh = @($yes | Where-Object { $_.ReportOnly -and $_.Blocks -and $_.AtHigh -and $_.Resources -notin 'None', 'Specific resources', 'Agents only' })
    $agentsOnly = @($yes | Where-Object { $_.AgentsOnly -and $_.AtHigh })
    $noEffect = @($yes | Where-Object { $_.NoEffect -and $_.AtHigh })
    $maybe = @($rows | Where-Object { $_.Applies -eq 'Maybe' -and $_.Live -and $_.AtHigh })
    if ($blocksHigh.Count) {
        $kind = 'Would block'
        $text = 'Blocked at High agent risk by: {0}.' -f (& $names $blocksHigh)
        if ($blocksNow.Count) { $text += ' Blocked now.' }
        elseif ($level -ne 'none') { $text += (" Its risk is {0}, which no enforced policy covers yet." -f $level) }
        else { $text += ' Not blocked now: Entra has not flagged it, and agent risk comes from Entra''s own detections or from confirming it compromised.' }
    }
    elseif ($reportHigh.Count) { $kind = 'Report-only'; $text = 'Not enforced. Only report-only policies would block it at High: {0}.' -f (& $names $reportHigh) }
    elseif ($agentsOnly.Count) { $kind = 'Wrong resources'; $text = '{0} covers only tokens requested for an agent, not what the agent calls, such as Microsoft Graph or an MCP server. Set its target resources to All resources.' -f (& $names $agentsOnly) }
    elseif ($noEffect.Count) { $kind = 'No effect'; $text = '{0} is on but protects no resources, so it never applies.' -f (& $names $noEffect) }
    elseif ($maybe.Count) { $kind = 'Possible'; $text = 'An attribute-based policy may apply ({0}); the agent''s attributes are not read here.' -f (& $names $maybe) }
    else { $kind = 'Not covered'; $text = 'No enforced policy blocks it at High agent risk.' }
    [pscustomobject]@{ Agent = $Agent; Risk = $level; Kind = $kind; Verdict = $text; BlockedNow = [bool]$blocksNow.Count; Policies = $rows.ToArray() }
}

# Entra's own record of each agent identity: its app id and blueprint, so a policy that names the blueprint is recognised.
function Get-AgentIdentityIds {
    param([string[]]$IdentityIds)
    $ids = @($IdentityIds | Where-Object { $_ } | Get-Distinct)
    $map = @{}
    if ($ids.Count -eq 0) { return $map }
    $res = Invoke-GraphBatch -Version beta -Requests @($ids | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_`?`$select=id,appId,agentIdentityBlueprintId,displayName" } })
    $blueprints = @{}
    foreach ($id in $ids) {
        $r = $res[$id]
        $body = if ($r -and $r.Status -eq 200) { $r.Body } else { $null }
        $map[$id] = [pscustomobject]@{ Identity = $id; AppId = $(if ($body) { [string]$body.appId } else { '' }); Blueprint = $(if ($body) { [string]$body.agentIdentityBlueprintId } else { '' }); Principal = ''; Name = $(if ($body) { [string]$body.displayName } else { '' }) }
        if ($map[$id].Blueprint) { $blueprints[$map[$id].Blueprint] = $true }
    }
    $pr = Get-ServicePrincipalsByAppId -AppIds @($blueprints.Keys) -Version beta
    foreach ($id in $ids) {
        $bp = $map[$id].Blueprint
        if ($bp -and $pr.ContainsKey($bp)) { $map[$id].Principal = [string]$pr[$bp].id }
    }
    $map
}

# The agent identities Entra ID Protection currently rates as at risk or confirmed compromised.
function Get-EntraRiskyAgentIds {
    foreach ($r in (Get-GraphAll -Uri $script:RiskBase)) { if ([string]$r.riskState -in 'atRisk', 'confirmedCompromised') { [string]$r.id } }
}

# Ask Entra's What If evaluator which block policies apply when an agent identity, at a risk level, requests a token for a resource.
# Asks are { Identity; Resource; Risk }. Returns 'identity|resource|risk' -> { Enforced; ReportOnly }, or $null where Entra would not
# evaluate it (a discovered identity with no service principal, for example).
function Get-AgentCaWhatIf {
    param([object[]]$Asks)
    $keys = @{}; $n = 0
    $requests = foreach ($a in @($Asks)) {
        $key = '{0}|{1}|{2}' -f $a.Identity, $a.Resource, $a.Risk
        if ($keys.Values -contains $key) { continue }
        $id = "w$n"; $n++; $keys[$id] = $key
        $conditions = @{ devicePlatform = 'windows'; clientAppType = 'mobileAppsAndDesktopClients' }
        if ($a.Risk -ne 'none') { $conditions['agentIdRiskLevel'] = $a.Risk }
        $body = @{ signInIdentity = @{ '@odata.type' = '#microsoft.graph.agentSignIn'; agentServicePrincipalId = $a.Identity }
                   signInContext = @{ '@odata.type' = '#microsoft.graph.applicationContext'; includeApplications = @($a.Resource) }
                   signInConditions = $conditions; appliedPoliciesOnly = $true }
        @{ id = $id; method = 'POST'; url = '/identity/conditionalAccess/evaluate'; headers = @{ 'Content-Type' = 'application/json' }; body = $body }
    }
    $res = if ($n) { Invoke-GraphBatch -Version beta -Requests @($requests) -Activity 'Asking Entra What If' } else { @{} }
    $out = @{}
    foreach ($id in $keys.Keys) {
        $r = $res[$id]
        $out[$keys[$id]] = if ($r -and $r.Status -eq 200) {
            $blocks = @($r.Body.value | Where-Object { $_.policyApplies -and @($_.grantControls.builtInControls) -contains 'block' })
            [pscustomobject]@{ Enforced = @($blocks | Where-Object { $_.state -eq 'enabled' } | ForEach-Object { [string]$_.displayName })
                               ReportOnly = @($blocks | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' } | ForEach-Object { [string]$_.displayName }) }
        } else { $null }
    }
    $out
}

$script:CaSpnSeenKql = @'
EntraIdSpnSignInEvents
| where Timestamp > ago({DAYS}d)
| extend App = tolower(ApplicationId)
| where App in (apps) and ResourceId != "{EXCHANGE}"
| summarize Issued = dcountif(RequestId, ErrorCode == 0), Denied = dcountif(RequestId, ErrorCode == 53003), Last = max(Timestamp), LastDenied = maxif(Timestamp, ErrorCode == 53003),
            Resources = make_set(strcat(ResourceId, "|", ResourceDisplayName), 8) by App
'@
$script:CaUserRowsKql = @'
EntraIdSignInEvents
| where Timestamp > ago({DAYS}d)
| extend App = tolower(ApplicationId), Res = tolower(ResourceId), Who = tolower(AccountObjectId)
| where App in (apps) or Res in (apps) or Who in (accounts)
| extend Flow = case(Who in (accounts), "AgentUser", App in (apps), "Obo", "Inbound"), Key = case(Who in (accounts), Who, App in (apps), App, Res)
'@
$script:CaUserSeenKql = @'
| summarize Events = dcount(RequestId), Denied = dcountif(RequestId, ErrorCode == 53003), People = dcount(Who), Last = max(Timestamp), LastDenied = maxif(Timestamp, ErrorCode == 53003),
            Resources = make_set(strcat(ResourceId, "|", ResourceDisplayName), 8) by Flow, Key
'@
$script:CaUserPolicyKql = @'
| mv-expand pol = todynamic(ConditionalAccessPolicies)
| extend Policy = tostring(pol.displayName), Result = tostring(pol.result)
| where Result in ("success", "failure", "reportOnlyFailure", "reportOnlySuccess", "reportOnlyInterrupted")
| summarize Events = dcount(RequestId) by Flow, Key, Policy, Result
'@

# What the agents really did in Entra over the last days: tokens each identity got or was refused as itself, sign-ins for a user, requests
# to reach it, sign-ins of its user accounts, and the policies recorded on the user sign-ins. App ids and account ids are keys, lowercased.
function Get-AgentCaSeen {
    param([string[]]$AppIds, [string[]]$AgentUserIds, [int]$Days = $script:CaEvidenceDays)
    $clean = { param($list) @($list | Where-Object { $_ -match $script:GuidPattern } | ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct) }
    $apps = @(& $clean $AppIds); $accounts = @(& $clean $AgentUserIds)
    $seen = [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} }
    if (-not $apps.Count -and -not $accounts.Count) { return $seen }
    $let = "let apps = dynamic([$(ConvertTo-KqlList $apps)]);`nlet accounts = dynamic([$(ConvertTo-KqlList $accounts)]);`n"
    $fill = { param([string]$Kql) ($let + $Kql).Replace('{DAYS}', [string]$Days).Replace('{EXCHANGE}', $script:TokenExchangeAppId) }
    $hint = 'Reading agent sign-ins needs the ThreatHunting.Read.All permission and the Security Reader role.'
    foreach ($r in @(Invoke-HuntingQuery -Query (& $fill $script:CaSpnSeenKql) -Hint $hint)) {
        $seen.AppOnly[[string]$r.App] = [pscustomobject]@{ Issued = [int]$r.Issued; Denied = [int]$r.Denied; Last = $r.Last; LastDenied = $r.LastDenied; Resources = @($r.Resources) }
    }
    foreach ($r in @(Invoke-HuntingQuery -Query (& $fill ($script:CaUserRowsKql + "`n" + $script:CaUserSeenKql)) -Hint $hint)) {
        $seen.([string]$r.Flow)[[string]$r.Key] = [pscustomobject]@{ Events = [int]$r.Events; Denied = [int]$r.Denied; People = [int]$r.People; Last = $r.Last; LastDenied = $r.LastDenied; Resources = @($r.Resources) }
    }
    $lists = @{}
    foreach ($r in @(Invoke-HuntingQuery -Query (& $fill ($script:CaUserRowsKql + "`n" + $script:CaUserPolicyKql)) -Hint $hint)) {
        $k = '{0}|{1}' -f $r.Flow, $r.Key
        if (-not $lists.ContainsKey($k)) { $lists[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $lists[$k].Add([pscustomobject]@{ Policy = [string]$r.Policy; Result = [string]$r.Result; Events = [int]$r.Events })
    }
    foreach ($k in $lists.Keys) { $seen.Policies[$k] = $lists[$k].ToArray() }
    $seen
}

# Tokens each flagged agent still received after Entra's risk record last changed. Flagged is { App; Since }.
function Get-AgentTokensAfterRisk {
    param([object[]]$Flagged, [int]$Days = $script:CaEvidenceDays)
    $out = @{}
    $rows = @($Flagged | Where-Object { $_.App -match $script:GuidPattern -and $_.Since } | ForEach-Object {
        $d = [datetime]$_.Since
        '"{0}", datetime({1})' -f $_.App.ToLowerInvariant(), $(if ($d.Kind -eq 'Local') { $d.ToUniversalTime() } else { $d }).ToString('yyyy-MM-ddTHH:mm:ssZ') })
    if (-not $rows.Count) { return $out }
    $kql = 'let flagged = datatable(App:string, Since:datetime)[{0}];' -f ($rows -join ', ')
    $kql += "`nEntraIdSpnSignInEvents | where Timestamp > ago($($Days)d) | where ResourceId != `"$($script:TokenExchangeAppId)`" | extend App = tolower(ApplicationId)"
    $kql += "`n| join kind=inner flagged on App | where Timestamp >= Since"
    $kql += "`n| summarize Issued = dcountif(RequestId, ErrorCode == 0), Denied = dcountif(RequestId, ErrorCode == 53003), LastIssued = maxif(Timestamp, ErrorCode == 0) by App"
    foreach ($r in @(Invoke-HuntingQuery -Query $kql -Hint 'Reading agent sign-ins needs the ThreatHunting.Read.All permission.')) {
        $out[[string]$r.App] = [pscustomobject]@{ Issued = [int]$r.Issued; Denied = [int]$r.Denied; LastIssued = $r.LastIssued }
    }
    $out
}

# The policy behind each app-only result, from the Entra sign-in log (AuditLog.Read.All): the one place that names it. Returns app id ->
# { DeniedBy; WouldBlock }, each policy name -> sign-ins. Asks for named apps when there are few, otherwise for every agent identity,
# which takes no longer.
function Get-AgentSignInLog {
    param([string[]]$AppIds, [int]$Days = $script:CaEvidenceDays, [int]$Max = 3000)
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $apps = @($AppIds | Where-Object { $_ -match $script:GuidPattern } | Get-Distinct)
    $who = if ($apps.Count -and $apps.Count -le 15) { '(' + (@($apps | ForEach-Object { "appId eq '$_'" }) -join ' or ') + ')' } else { "agent/agentType eq 'agenticAppInstance'" }
    $uri = "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=createdDateTime ge $since and signInEventTypes/any(t: t eq 'servicePrincipal') and $who&`$select=appId,appliedConditionalAccessPolicies&`$top=500"
    $byApp = @{}; $n = 0
    foreach ($row in (Get-GraphAll -Uri $uri -Headers @{ Prefer = 'include-unknown-enum-members' } -Max $Max)) {
        $n++
        $app = ([string]$row.appId).ToLowerInvariant()
        foreach ($p in @($row.appliedConditionalAccessPolicies)) {
            $bucket = switch ([string]$p.result) { 'failure' { 'DeniedBy' } 'reportOnlyFailure' { 'WouldBlock' } default { '' } }
            if (-not $bucket) { continue }
            if (-not $byApp.ContainsKey($app)) { $byApp[$app] = [pscustomobject]@{ DeniedBy = @{}; WouldBlock = @{} } }
            $byApp[$app].$bucket[[string]$p.displayName] = 1 + [int]$byApp[$app].$bucket[[string]$p.displayName]
        }
    }
    [pscustomobject]@{ Rows = $n; Capped = [bool]($n -ge $Max); ByApp = $byApp }
}

# One entry of the directory audit log about a Conditional Access policy: when, who, and its state before and after.
function ConvertTo-CaPolicyChange {
    param([object]$Entry)
    $target = @($Entry.targetResources)[0]
    $state = @{ oldValue = ''; newValue = '' }
    foreach ($m in @($target.modifiedProperties)) {
        foreach ($side in 'oldValue', 'newValue') {
            if (-not $m.$side) { continue }
            try { $parsed = $m.$side | ConvertFrom-Json -ErrorAction Stop; if ($parsed.state) { $state[$side] = [string]$parsed.state } } catch { Write-Verbose $_.Exception.Message }
        }
    }
    $user = [string]$Entry.initiatedBy.user.userPrincipalName
    $app = [string]$Entry.initiatedBy.app.displayName
    [pscustomobject]@{ Time = $Entry.activityDateTime; Activity = [string]$Entry.activityDisplayName; Policy = [string]$target.displayName; By = $(if ($user) { $user } else { $app }); ByApp = [bool](-not $user -and $app); Old = $state.oldValue; New = $state.newValue }
}

# Every change to a Conditional Access policy in the last days, oldest first (AuditLog.Read.All).
function Get-CaPolicyChanges {
    param([int]$Days = $script:CaEvidenceDays, [int]$Max = 5000)
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $uri = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?`$filter=activityDateTime ge $since and category eq 'Policy'&`$top=500"
    @(Get-GraphAll -Uri $uri -Max $Max | Where-Object { $_.activityDisplayName -match 'conditional access policy' } | ForEach-Object { ConvertTo-CaPolicyChange $_ } | Sort-Object { [datetime]$_.Time })
}

# How a policy treats an agent, for telling agents apart. A report-only policy's attribute rule cannot change whether an agent is blocked,
# so it does not set the agent apart; the worst it can do to a shared answer is leave out a report-only policy.
function Get-CaPolicyPlace {
    param([object]$Policy, [string[]]$Ids)
    $place = (Test-AgentCaTarget -Policy $Policy -Ids $Ids).Result
    if ($place -eq 'Maybe' -and $Policy.State -ne 'enabled') { 'Rule' } else { $place }
}

# Which What If questions to ask. What If answers about one question a second, and an agent that never signed in and is not flagged gets
# the same answer as any other that every policy treats alike, so those share one question; an agent that signed in, is flagged, or may
# match the attribute rule of an enforced policy asks for itself. Agents are { Identity; Idle; Signature; Resources; Level }. Returns
# { Asks; SharedWith }.
function New-CaWhatIfPlan {
    param([object[]]$Agents)
    $first = @{}; $shared = @{}
    $asks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($a in @($Agents)) {
        if ($a.Idle -and $a.Signature -notmatch 'Maybe') {
            if ($first.ContainsKey($a.Signature)) { $shared[$a.Identity] = $first[$a.Signature]; continue }
            $first[$a.Signature] = $a.Identity
        }
        foreach ($res in @($a.Resources)) {
            $asks.Add([pscustomobject]@{ Identity = $a.Identity; Resource = $res; Risk = 'high' })
            if ($a.Level -in 'low', 'medium') { $asks.Add([pscustomobject]@{ Identity = $a.Identity; Resource = $res; Risk = $a.Level }) }
        }
    }
    [pscustomobject]@{ Asks = $asks.ToArray(); SharedWith = $shared }
}

# The resources to test an agent against: the ones it really requested tokens for, and always Microsoft Graph.
function Get-CaTestResources {
    param([object]$Seen)
    $list = @(@($Seen.Resources) | Where-Object { $_ } | ForEach-Object {
        $part = ([string]$_).Split('|', 2)
        [pscustomobject]@{ Id = $part[0].ToLowerInvariant(); Name = $(if ($part.Count -gt 1 -and $part[1]) { $part[1] } else { $part[0] }) }
    } | Where-Object { $_.Id -ne $script:TokenExchangeAppId })
    if ($list.Id -notcontains $script:GraphAppId) { $list = @([pscustomobject]@{ Id = $script:GraphAppId; Name = 'Microsoft Graph' }) + $list }
    @($list | Select-Object -First 4)
}

function Format-CaSeen {
    param([int]$Tokens, [int]$Denied, [object]$Last, [string]$Word = 'token(s) issued')
    if (-not ($Tokens -or $Denied)) { return "No sign-in in the last $($script:CaEvidenceDays) days." }
    'Last {0} days: {1} {2}, {3} denied by Conditional Access; last seen {4}.' -f $script:CaEvidenceDays, $Tokens, $Word, $Denied, (Format-When $Last)
}

# The agent acting as itself. What If decides, for each resource the agent really uses. A denial makes it proven only when the sign-in log
# names a policy that is still enforced: a denial by a policy since switched off proves nothing about today.
function Get-AppOnlyCaFlow {
    param([object]$Coverage, [string]$Identity, [object]$Seen, [hashtable]$Answers, [object]$Log)
    $issued = [int]$Seen.Issued; $denied = [int]$Seen.Denied
    $tested = @(Get-CaTestResources $Seen | ForEach-Object {
        $w = $Answers['{0}|{1}|high' -f $Identity, $_.Id]
        if ($w) { [pscustomobject]@{ Name = $_.Name; Enforced = @($w.Enforced); ReportOnly = @($w.ReportOnly) } }
    })
    $list = { param($set) @($set | ForEach-Object { $_.Name }) -join ', ' }
    if (-not $tested.Count) { $grade = $Coverage.Kind; $text = $Coverage.Verdict + ' Entra''s What If evaluator gave no answer for this agent, so this comes from the policy settings.' }
    else {
        $covered = @($tested | Where-Object { $_.Enforced.Count }); $missed = @($tested | Where-Object { -not $_.Enforced.Count })
        $policies = @($covered | ForEach-Object { $_.Enforced } | Get-Distinct)
        $reporting = @($tested | ForEach-Object { $_.ReportOnly } | Get-Distinct)
        if ($covered.Count -eq $tested.Count) { $grade = 'Would block'; $text = 'What If: at High risk it is blocked for {0}, by {1}.' -f (& $list $tested), ($policies -join '; ') }
        elseif ($covered.Count) { $grade = 'Partly'; $text = 'What If: at High risk it is blocked for {0} but not for {1}.' -f (& $list $covered), (& $list $missed) }
        elseif ($reporting.Count) { $grade = 'Report-only'; $text = 'What If: nothing enforced blocks it at High risk. Only report-only: {0}.' -f ($reporting -join '; ') }
        elseif ($Coverage.Kind -in 'Wrong resources', 'No effect') { $grade = $Coverage.Kind; $text = $Coverage.Verdict }
        else { $grade = 'Not covered'; $text = 'What If: nothing blocks it at High risk for {0}.' -f (& $list $tested) }
        $named = if ($Log) { $Log.ByApp[$Identity] }
        $proof = @(if ($named) { $named.DeniedBy.Keys | Where-Object { $policies -contains $_ } })
        if ($grade -eq 'Would block' -and $proof.Count) { $grade = 'Proven'; $text += ' Real denials by: {0}.' -f ($proof -join '; ') }
        if ($named -and $named.WouldBlock.Count) { $text += ' Report-only policies logged they would have blocked it: {0}.' -f (@($named.WouldBlock.Keys) -join '; ') }
    }
    [pscustomobject]@{ Flow = 'As itself'; Used = [bool]($issued -or $denied); Grade = $grade; Text = ('{0} {1}' -f $text, (Format-CaSeen $issued $denied $Seen.Last)) }
}

# The agent with its own user account. Only a policy on agent users reaches it; "All users" does not. What If cannot tell these apart yet,
# so the settings decide and a real denial proves it.
function Get-AgentUserCaFlow {
    param([string[]]$UserIds, [object[]]$Policies, [hashtable]$Seen, [hashtable]$SeenPolicies)
    $users = @($UserIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    if (-not $users.Count) { return [pscustomobject]@{ Flow = 'Own user account'; Used = $false; Grade = ''; Text = 'It has no agent user account.' } }
    $blocking = @($Policies | Where-Object { $_.Blocks -and $_.TargetsAgentUsers -and $_.ResourceScope -notin 'None', 'Specific resources', 'Agents only' -and (-not $_.RiskLevels.Count -or $_.RiskLevels -contains 'high') })
    $state = { param($p, $wanted) @($users | Where-Object { (Test-AgentUserCaTarget -Policy $p -UserId $_) -eq 'Yes' }).Count -eq $users.Count -and $p.State -eq $wanted }
    $enforced = @($blocking | Where-Object { & $state $_ 'enabled' })
    $reporting = @($blocking | Where-Object { & $state $_ 'enabledForReportingButNotEnforced' })
    $some = @($blocking | Where-Object { $p = $_; $p.State -eq 'enabled' -and @($users | Where-Object { (Test-AgentUserCaTarget -Policy $p -UserId $_) -eq 'Yes' }).Count })
    $events = 0; $denied = 0; $last = $null; $failed = @()
    foreach ($u in $users) {
        $s = $Seen[$u]
        if ($s) { $events += [int]$s.Events; $denied += [int]$s.Denied; if (-not $last -or ($s.Last -and [datetime]$s.Last -gt [datetime]$last)) { $last = $s.Last } }
        $failed += @($SeenPolicies["AgentUser|$u"] | Where-Object { $_.Result -eq 'failure' } | ForEach-Object { $_.Policy })
    }
    if ($enforced.Count) {
        $proof = @($failed | Where-Object { @($enforced | ForEach-Object { $_.Name }) -contains $_ } | Get-Distinct)
        $grade = if ($proof.Count) { 'Proven' } else { 'Would block' }
        $text = 'At High risk it is blocked by {0}.' -f (@($enforced | ForEach-Object { $_.Name }) -join '; ')
    }
    elseif ($some.Count) { $grade = 'Partly'; $text = 'Only some of its agent user accounts are targeted by {0}.' -f (@($some | ForEach-Object { $_.Name }) -join '; ') }
    elseif ($reporting.Count) { $grade = 'Report-only'; $text = 'Not enforced. Only report-only: {0}.' -f (@($reporting | ForEach-Object { $_.Name }) -join '; ') }
    else { $grade = 'Not covered'; $text = 'No policy targets agent users. A policy on users, even All users, does not apply to an agent user account, and neither does one on its agent identity.' }
    [pscustomobject]@{ Flow = 'Own user account'; Used = [bool]($events -or $denied); Grade = $grade; Text = ('{0} {1}' -f $text, (Format-CaSeen $events $denied $last 'sign-in(s)')) }
}

# The agent acting for a signed-in user. The token is the user's, so a policy on the agent identity is never evaluated. What reaches this
# flow is a user policy for agent-assisted flows, or one that names the agent as the resource, which stops users reaching it at all.
function Get-OboCaFlow {
    param([string[]]$AgentApps, [object[]]$Policies, [hashtable]$Obo, [hashtable]$Inbound, [hashtable]$SeenPolicies)
    $apps = @($AgentApps | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct)
    $events = 0; $denied = 0; $last = $null; $people = 0; $recorded = New-Object 'System.Collections.Generic.List[object]'
    foreach ($a in $apps) {
        foreach ($set in @(@{ Flow = 'Obo'; Rows = $Obo }, @{ Flow = 'Inbound'; Rows = $Inbound })) {
            $s = $set.Rows[$a]
            if ($s) { $events += [int]$s.Events; $denied += [int]$s.Denied; $people = [Math]::Max($people, [int]$s.People); if (-not $last -or ($s.Last -and [datetime]$s.Last -gt [datetime]$last)) { $last = $s.Last } }
            foreach ($r in @($SeenPolicies["$($set.Flow)|$a"])) { if ($r) { $recorded.Add($r) } }
        }
    }
    $onUsers = @($Policies | Where-Object { $_.TargetsUsers -and $_.Blocks })
    $assisted = @($onUsers | Where-Object { $_.AgentAssisted -and $_.ResourceScope -notin 'None', 'Specific resources', 'Agents only' })
    $namesIt = @($onUsers | Where-Object { $p = $_; $p.State -eq 'enabled' -and ($p.ResourceScope -eq 'Agents only' -or @($p.Resources | Where-Object { $apps -contains ([string]$_).ToLowerInvariant() }).Count) })
    $on = @($assisted | Where-Object { $_.State -eq 'enabled' })
    $reporting = @($assisted | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' })
    $names = { param($set) @($set | ForEach-Object { $_.Name }) -join '; ' }
    $failed = @($recorded | Where-Object { $_.Result -eq 'failure' } | ForEach-Object { $_.Policy } | Get-Distinct)
    $enforcedNames = @($Policies | Where-Object { $_.State -eq 'enabled' } | ForEach-Object { $_.Name })
    $proof = @($failed | Where-Object { $enforcedNames -contains $_ })
    $userPolicies = @($recorded | Where-Object { $_.Result -in 'success', 'failure' } | ForEach-Object { $_.Policy } | Get-Distinct)
    if ($on.Count -or $namesIt.Count) {
        $grade = if ($proof.Count) { 'Proven' } else { 'Would block' }
        $parts = @()
        if ($on.Count) { $parts += 'Agent-assisted flows are blocked by {0}{1}.' -f (& $names $on), $(if (@($on | Where-Object { $_.SessionRiskLevels.Count }).Count) { ' at the agent session risk it sets' } else { '' }) }
        if ($namesIt.Count) { $parts += 'Users are blocked from reaching this agent by {0}.' -f (& $names $namesIt) }
        $text = $parts -join ' '
    }
    elseif ($reporting.Count) { $grade = 'Report-only'; $text = 'Not enforced. Only report-only for agent-assisted flows: {0}.' -f (& $names $reporting) }
    elseif (@($Policies | Where-Object { $_.TargetsUsers -and $_.State -eq 'enabled' }).Count) {
        $grade = 'User policies only'
        $riskPolicies = @($Policies | Where-Object { $_.State -eq 'enabled' -and $_.UserRiskLevels.Count -and $_.TargetsUsers })
        $forAll = @($riskPolicies | Where-Object { $_.AllUsers })
        $riskText = if ($forAll.Count) { ' Entra counts the agent''s risky activity here against the person, and a user-risk policy responds: {0}.' -f (& $names $forAll) }
                    elseif ($riskPolicies.Count) { ' Entra counts the agent''s risky activity here against the person, but the user-risk policy covers only some users: {0}.' -f (& $names $riskPolicies) }
                    else { ' Entra counts the agent''s risky activity here against the person, and no user-risk policy is enforced.' }
        $text = 'Only policies on the signed-in user apply{0}. No policy treats this as an agent, so a policy on its identity or its agent risk does not stop it.{1} A policy for agent-assisted flows or one naming it as a resource can. Disabling its identity or removing its permissions should stop it too, but that has not been tested.' -f $(if ($userPolicies.Count) { " ($($userPolicies -join '; '))" } else { '' }), $riskText
    }
    else { $grade = 'Not covered'; $text = 'No enforced policy applies to users, so nothing is checked when this agent acts for one.' }
    [pscustomobject]@{ Flow = 'For a user'; Used = [bool]($events -or $denied); Grade = $grade; Text = ('{0} {1}' -f $text, (Format-CaSeen $events $denied $last 'sign-in(s)')) }
}

$script:CaKindOrder = @{ 'Not covered' = 0; 'Wrong resources' = 1; 'No effect' = 2; 'Partly' = 3; 'Report-only' = 4; 'Possible' = 5; 'User policies only' = 6; 'Would block' = 7; 'Proven' = 8 }

# One verdict for an agent: the worst of the flows it really uses or, when it has signed in to none, of the flow its kind uses by
# default: its own user account for an agent made from an agent user template, otherwise acting as itself.
function Get-AgentCaOverall {
    param([object[]]$Flows, [string]$Fallback = 'As itself')
    $used = @($Flows | Where-Object { $_.Used -and $_.Grade })
    $from = if ($used.Count) { $used } else { @($Flows | Where-Object { $_.Flow -eq $Fallback -and $_.Grade }) }
    @($from | Sort-Object @{ e = { $script:CaKindOrder[$_.Grade] } } | Select-Object -First 1)[0]
}

# What is wrong or worth knowing across the tenant, worst first. Rows are the report's agent rows.
function Get-AgentCaFindings {
    param([object[]]$Policies, [object]$SecurityDefaults, [string[]]$AgentUserIds, [object[]]$Rows, [object[]]$Changes, [bool]$HasAuditLog, [hashtable]$NoIdentityKinds = @{})
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Level, [string]$Text) $out.Add([pscustomobject]@{ Level = $Level; Finding = $Text }) }
    $names = { param($set) @($set | ForEach-Object { $_.Name }) -join '; ' }
    if ($SecurityDefaults -eq $true) { & $add 'Problem' 'Security defaults are on, so Conditional Access policies do not apply at all.' }
    $identity = @($Policies | Where-Object { $_.TargetsAgentIdentities -and $_.Blocks -and (-not $_.RiskLevels.Count -or $_.RiskLevels -contains 'high') })
    $enforcedAll = @($identity | Where-Object { $_.State -eq 'enabled' -and $_.ResourceScope -notin 'None', 'Specific resources', 'Agents only' })
    if (-not $enforcedAll.Count) {
        $ready = @($identity | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' -and $_.AllAgents -and $_.ResourceScope -eq 'All resources' })
        & $add 'Problem' ('No enforced policy blocks agent identities on all resources at High risk.{0}' -f $(if ($ready.Count) { " Report-only and ready to turn on: $(& $names $ready)." } else { '' }))
    }
    # The catalog can list one identity more than once, so agents are counted by identity.
    $byIdentity = { param($set) @($set | Group-Object IdentityId | ForEach-Object { $_.Group[0] }) }
    $flagged = @(& $byIdentity @($Rows | Where-Object { $_.Risk -eq 'high' -and -not $_.BlockedNow }))
    if ($flagged.Count) { & $add 'Problem' ('{0} agent(s) at High risk are not blocked now: {1}.' -f $flagged.Count, ((@($flagged | Select-Object -First 8 | ForEach-Object { $_.Agent })) -join '; ')) }
    $never = @($Policies | Where-Object { $_.State -eq 'enabled' -and $_.Blocks -and $_.ResourceScope -eq 'None' -and ($_.TargetsAgentIdentities -or $_.TargetsAgentUsers) })
    if ($never.Count) { & $add 'Problem' ('Enabled but protecting no resources, so it never applies: {0}. Set its target resources.' -f (& $names $never)) }
    $agentsOnly = @($Policies | Where-Object { $_.State -eq 'enabled' -and $_.Blocks -and $_.ResourceScope -eq 'Agents only' -and $_.TargetsAgentIdentities })
    if ($agentsOnly.Count) { & $add 'Problem' ('Targets All agent resources, which covers only tokens requested for an agent, not Microsoft Graph, SharePoint or MCP servers: {0}.' -f (& $names $agentsOnly)) }
    $accounts = @($AgentUserIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $misnamed = @($Policies | Where-Object { $_.Blocks -and @($_.NamedUsers | Where-Object { $accounts -contains ([string]$_).ToLowerInvariant() }).Count })
    if ($misnamed.Count) { & $add 'Problem' ('Names agent user accounts under Users, which Entra does not apply to them: {0}. Target them as agent users instead.' -f (& $names $misnamed)) }
    $late = @(& $byIdentity @($Rows | Where-Object { $_.TokensAfterRisk -gt 0 }))
    if ($late.Count) { & $add 'Warning' ('{0} flagged agent(s) received tokens after Entra''s risk record last changed: {1}. The policy was off, did not cover the resource, or the change had not taken effect yet.' -f $late.Count, (@($late | Select-Object -First 8 | ForEach-Object { '{0} ({1})' -f $_.Agent, $_.TokensAfterRisk }) -join '; ')) }
    if ($accounts.Count -and -not @($Policies | Where-Object { $_.TargetsAgentUsers -and $_.State -eq 'enabled' -and $_.Blocks }).Count) { & $add 'Warning' ('{0} agent user account(s) exist and no enforced policy targets agent users, so nothing blocks them. Microsoft''s template is "Block agent users with high risk".' -f $accounts.Count) }
    if (-not @($Policies | Where-Object { $_.AgentAssisted -and $_.State -eq 'enabled' -and $_.Blocks }).Count) { & $add 'Warning' 'No enforced policy covers agent-assisted (on-behalf-of) flows. Microsoft''s template is "Block assistive agent flows with high risk" (preview, Entra ID P2).' }
    $riskPolicies = @($Policies | Where-Object { $_.State -eq 'enabled' -and $_.UserRiskLevels.Count -and $_.TargetsUsers })
    if (-not @($riskPolicies | Where-Object { $_.AllUsers }).Count) { & $add 'Warning' ('No enforced user-risk policy covers all users{0}. When an agent acts for a person, Entra counts its risky activity against that person, so a user-risk policy is what responds.' -f $(if ($riskPolicies.Count) { " (only some users: $(& $names $riskPolicies))" } else { '' })) }
    $typed = @(& $byIdentity @($Rows | Where-Object { $_.AgentType }))
    $studio = @($typed | Where-Object { $_.AgentType -eq 'Copilot Studio' }).Count
    if ($studio) { & $add 'Note' ('{0} Copilot Studio agent(s): a policy on the agent identity applies only when they run in Teams. Elsewhere their connectors use the person''s credentials, so only that person''s policies apply, or the maker''s, which no policy can tell apart; restrict maker credentials in the Power Platform admin center.' -f $studio) }
    $foundry = @($typed | Where-Object { $_.AgentType -eq 'Foundry' }).Count
    if ($foundry) { & $add 'Note' ('{0} Foundry agent(s): a policy on the agent identity reaches only tools that sign in as the agent. No policy reaches a tool on an API key or the project''s managed identity.' -f $foundry) }
    $labels = [ordered]@{ 'Declarative' = 'declarative, which run inside Microsoft 365 Copilot as the person'; 'Agent user template' = 'agent user templates, whose agents have their own user account'
                          'Copilot Studio' = 'Copilot Studio without an agent identity (older ones use an app registration, which only a workload identity policy reaches)'; 'Foundry' = 'Foundry without an agent identity'; 'Other' = 'other apps and agents' }
    $parts = @(foreach ($k in $labels.Keys) { if ($NoIdentityKinds[$k]) { '{0} {1}' -f $NoIdentityKinds[$k], $labels[$k] } })
    if ($parts.Count) { & $add 'Note' ('Catalog entries without an agent identity, which no policy on agents reaches, only the policies of the person using them: {0}.' -f ($parts -join '; ')) }
    if ($HasAuditLog -and @($Changes).Count) {
        $byApps = @($Changes | Where-Object { $_.ByApp })
        $off = @($Changes | Where-Object { $_.Old -eq 'enabled' -and $_.New -ne 'enabled' })
        & $add 'Warning' ('Conditional Access policies changed {0} time(s) in {1} days, {2} of them by applications ({3}), and {4} change(s) took a policy out of enforcement. A policy that is on now may not stay on.' -f @($Changes).Count, $script:CaEvidenceDays, $byApps.Count, (@($byApps | ForEach-Object { $_.By } | Get-Distinct) -join '; '), $off.Count)
    }
    & $add 'Note' 'A new or removed policy can take more than 15 minutes to reach every sign-in, with mixed results meanwhile, so have a High risk block on before you need it: confirming an agent compromised under a policy already on took minutes. Tokens already issued last until they expire. Conditional Access never applies to API keys, to the token exchange step, or to a blueprint creating identities.'
    if (-not $HasAuditLog) { & $add 'Note' 'Add the AuditLog.Read.All permission to see which policy caused each denial, what report-only policies would have blocked, and when policies changed. Until then nothing can be graded Proven for an agent acting as itself.' }
    @($out | Sort-Object @{ e = { @{ Problem = 0; Warning = 1; Note = 2 }[$_.Level] } })
}

# Evidence for a set of catalog agents. Anything that cannot be read is named in Gaps and the verdicts fall back on what could be.
function Get-AgentCaReport {
    param([object[]]$Packages, [scriptblock]$OnProgress, [switch]$WithUnlistedAgentUsers)
    $say = { param($m) if ($OnProgress) { & $OnProgress $m } }
    $gaps = New-Object 'System.Collections.Generic.List[string]'
    $attempt = { param([string]$What, [scriptblock]$Read) try { & $Read } catch { $gaps.Add(('{0}: {1}' -f $What, $_.Exception.Message)); $null } }
    $withId = @($Packages | Where-Object { $_.agentIdentityId })
    & $say 'Reading Conditional Access policies and agent risk...'
    $policies = @(Get-AgentCaPolicies)
    $defaults = & $attempt 'Security defaults' { (Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy').isEnabled }
    $userMap = & $attempt 'Agent user accounts' { Get-AgentUserIdsByIdentity }
    if (-not $userMap) { $userMap = @{} }
    # Agents with their own user account are made from templates, and the catalog does not link them to their identity. When every
    # agent is checked, those identities get a row of their own.
    if ($WithUnlistedAgentUsers) {
        $listed = @($withId | ForEach-Object { ([string]$_.agentIdentityId).ToLowerInvariant() })
        $withId += @($userMap.Keys | Where-Object { $listed -notcontains $_ } | Sort-Object | ForEach-Object { [pscustomobject]@{ id = ''; displayName = ''; agentIdentityId = $_; Unlisted = $true } })
    }
    $ids = Get-AgentIdentityIds @($withId | ForEach-Object { $_.agentIdentityId })
    $risk = Get-AgentRiskStates @($withId | ForEach-Object { $_.agentIdentityId })
    $accountIds = @($userMap.Values | ForEach-Object { $_ })
    $key = { param([string]$Id) $Id.ToLowerInvariant() }
    $appOf = @{}
    foreach ($p in $withId) { $i = $ids[[string]$p.agentIdentityId]; $appOf[[string]$p.agentIdentityId] = $(if ($i -and $i.AppId) { (& $key $i.AppId) } else { (& $key ([string]$p.agentIdentityId)) }) }
    $mineAccounts = @($withId | ForEach-Object { $userMap[(& $key ([string]$_.agentIdentityId))] } | ForEach-Object { $_ })
    $agentApps = @(@($appOf.Values) + @($ids.Values | ForEach-Object { $_.Blueprint }) | Where-Object { $_ })
    & $say 'Reading what these agents did in Entra over the last 30 days...'
    $seen = & $attempt 'Agent sign-ins' { Get-AgentCaSeen -AppIds $agentApps -AgentUserIds $mineAccounts }
    if (-not $seen) { $seen = [pscustomobject]@{ AppOnly = @{}; Obo = @{}; Inbound = @{}; AgentUser = @{}; Policies = @{} } }
    $flagged = @($withId | Where-Object { $s = $risk[[string]$_.agentIdentityId]; $s -and $s.Modified -and ($s.State -eq 'confirmedCompromised' -or ($s.State -eq 'atRisk' -and $s.Level -eq 'high')) } | ForEach-Object { [pscustomobject]@{ App = $appOf[[string]$_.agentIdentityId]; Since = $risk[[string]$_.agentIdentityId].Modified } })
    $after = & $attempt 'Tokens after risk' { Get-AgentTokensAfterRisk -Flagged $flagged }
    if (-not $after) { $after = @{} }
    $hasAudit = [bool](Test-GraphScope 'AuditLog.Read.All')
    $log = $null; $changes = @()
    if ($hasAudit) {
        if ($seen.AppOnly.Count) {
            & $say 'Reading the policy behind each sign-in from the Entra sign-in log...'
            $log = & $attempt 'Entra sign-in log' { Get-AgentSignInLog -AppIds @($seen.AppOnly.Keys) }
            if ($log -and $log.Capped) { $gaps.Add('Entra sign-in log: only the most recent rows were read.') }
        }
        $changes = @(& $attempt 'Directory audit log' { Get-CaPolicyChanges })
    }
    $idPolicies = @($policies | Where-Object { $_.TargetsAgentIdentities })
    $plan = New-CaWhatIfPlan -Agents @($withId | ForEach-Object {
        $i = $ids[[string]$_.agentIdentityId]; $state = $risk[[string]$_.agentIdentityId]; $app = $appOf[[string]$_.agentIdentityId]; $known = @($_.agentIdentityId, $i.AppId, $i.Blueprint, $i.Principal)
        [pscustomobject]@{ Identity = (& $key ([string]$_.agentIdentityId)); Idle = [bool](-not $seen.AppOnly[$app] -and (-not $state -or $state.Level -in '', 'none'))
                           Signature = (@($idPolicies | ForEach-Object { Get-CaPolicyPlace -Policy $_ -Ids $known }) -join ','); Resources = @(Get-CaTestResources $seen.AppOnly[$app] | ForEach-Object { $_.Id }); Level = $(if ($state) { $state.Level } else { 'none' }) }
    })
    & $say ("Asking Entra's What If evaluator {0} question(s) about {1} agent(s)..." -f @($plan.Asks).Count, $withId.Count)
    $whatIf = & $attempt 'What If' { Get-AgentCaWhatIf -Asks @($plan.Asks) }
    if (-not $whatIf) { $whatIf = @{} }
    foreach ($agent in $plan.SharedWith.Keys) { $whatIf['{0}|{1}|high' -f $agent, $script:GraphAppId] = $whatIf['{0}|{1}|high' -f $plan.SharedWith[$agent], $script:GraphAppId] }
    $rows = foreach ($p in $withId) {
        $identity = & $key ([string]$p.agentIdentityId)
        $app = $appOf[[string]$p.agentIdentityId]
        $i = $ids[[string]$p.agentIdentityId]; $state = $risk[[string]$p.agentIdentityId]
        $level = if ($state) { $state.Level } else { 'none' }
        $kind = if ($p.Unlisted) { 'Own user account' } else { Get-AgentKind $p }
        $name = if (-not $p.Unlisted) { $p.displayName } elseif ($i -and $i.Name) { $i.Name } else { [string]$p.agentIdentityId }
        $cov = Get-AgentCaCoverage -Agent $name -Ids @($p.agentIdentityId, $i.AppId, $i.Blueprint, $i.Principal) -Policies $policies -RiskLevel $level
        $appSeen = $seen.AppOnly[$app]
        $asItself = Limit-AsItselfByKind -Kind $kind -Flow (Get-AppOnlyCaFlow -Coverage $cov -Identity $identity -Seen $appSeen -Answers $whatIf -Log $(if ($log) { [pscustomobject]@{ ByApp = @{ $identity = $log.ByApp[$app] } } }))
        $ownAccount = Get-AgentUserCaFlow -UserIds @($userMap[$identity]) -Policies $policies -Seen $seen.AgentUser -SeenPolicies $seen.Policies
        $forUser = Get-OboCaFlow -AgentApps @($app, $(if ($i.Blueprint) { $i.Blueprint })) -Policies $policies -Obo $seen.Obo -Inbound $seen.Inbound -SeenPolicies $seen.Policies
        $flows = @($asItself, $ownAccount, $forUser)
        $worst = Get-AgentCaOverall $flows -Fallback $(if ($kind -eq 'Own user account') { 'Own user account' } else { 'As itself' })
        # What If at the agent's real risk level decides whether it is blocked now, on every resource it uses.
        $now = @(if ($level -ne 'none') { foreach ($res in (Get-CaTestResources $appSeen)) { $whatIf['{0}|{1}|{2}' -f $identity, $res.Id, $level] } })
        if ($now.Count -and @($now | Where-Object { $_ }).Count -eq $now.Count) { $cov.BlockedNow = [bool](@($now | Where-Object { $_.Enforced.Count }).Count -eq $now.Count) }
        $late = $after[$app]
        $cell = { param($f) if (-not $f.Grade) { 'none' } elseif ($f.Used) { $f.Grade } else { '{0}, not seen' -f $f.Grade } }
        $cov | Add-Member -NotePropertyName Id -NotePropertyValue $p.id -PassThru | Add-Member -NotePropertyName IdentityId -NotePropertyValue $p.agentIdentityId -PassThru |
            Add-Member -NotePropertyName AgentType -NotePropertyValue $kind -PassThru |
            Add-Member -NotePropertyName AsItselfCell -NotePropertyValue (& $cell $asItself) -PassThru | Add-Member -NotePropertyName OwnAccountCell -NotePropertyValue (& $cell $ownAccount) -PassThru |
            Add-Member -NotePropertyName ForUserCell -NotePropertyValue (& $cell $forUser) -PassThru |
            Add-Member -NotePropertyName EntraRisk -NotePropertyValue (Format-AgentRisk $state) -PassThru |
            Add-Member -NotePropertyName Overall -NotePropertyValue $worst.Grade -PassThru | Add-Member -NotePropertyName Meaning -NotePropertyValue $worst.Text -PassThru |
            Add-Member -NotePropertyName Flows -NotePropertyValue $flows -PassThru |
            Add-Member -NotePropertyName AsItself -NotePropertyValue $asItself.Grade -PassThru | Add-Member -NotePropertyName OwnAccount -NotePropertyValue $(if ($ownAccount.Grade) { $ownAccount.Grade } else { 'none' }) -PassThru | Add-Member -NotePropertyName ForUser -NotePropertyValue $forUser.Grade -PassThru |
            Add-Member -NotePropertyName FlowsUsed -NotePropertyValue $(if (@($flows | Where-Object { $_.Used }).Count) { @($flows | Where-Object { $_.Used } | ForEach-Object { $_.Flow }) -join ', ' } else { 'None seen' }) -PassThru |
            Add-Member -NotePropertyName BlockedNowText -NotePropertyValue $(if ($cov.BlockedNow -and $kind -eq 'Copilot Studio') { 'Yes, in Teams only' } elseif ($cov.BlockedNow) { 'Yes' } elseif ($level -eq 'none') { 'Not flagged' } else { 'No' }) -PassThru |
            Add-Member -NotePropertyName TokensAfterRisk -NotePropertyValue $(if ($late) { [int]$late.Issued } else { 0 }) -PassThru
    }
    $rows = @($rows)
    $noIdentity = @($Packages | Where-Object { -not $_.agentIdentityId })
    $kinds = @{}
    foreach ($p in $noIdentity) { $k = Get-AgentKind $p; $kinds[$k] = 1 + [int]$kinds[$k] }
    [pscustomobject]@{
        Rows = $rows; PolicyCount = $policies.Count
        AgentPolicies = @($policies | Where-Object { $_.TargetsAgentIdentities }).Count
        AgentUserPolicies = @($policies | Where-Object { $_.TargetsAgentUsers }).Count
        NoIdentity = @($noIdentity | ForEach-Object { $_.displayName }); NoIdentityKinds = $kinds
        NeverApply = @($policies | Where-Object { $_.TargetsAgentIdentities -and $_.State -eq 'enabled' -and $_.Blocks -and $_.ResourceScope -eq 'None' } | ForEach-Object { $_.Name })
        NotBlockedNow = @($rows | Where-Object { $_.Overall -in 'Would block', 'Proven' -and -not $_.BlockedNow } | ForEach-Object { $_.Agent })
        Findings = @(Get-AgentCaFindings -Policies $policies -SecurityDefaults $defaults -AgentUserIds $accountIds -Rows $rows -Changes $changes -HasAuditLog $hasAudit -NoIdentityKinds $kinds)
        Gaps = $gaps.ToArray(); HasAuditLog = $hasAudit; Changes = $changes
    }
}

# The policies that give an agent its settings verdict, as one string: the enforced blocking policies for Would block, the report-only ones
# for Report-only, and so on. Not covered has none.
function Get-AgentCaCovering {
    param([object]$Row)
    $match = switch ($Row.Kind) {
        'Would block'     { { $_.Applies -eq 'Yes' -and $_.Live -and $_.AtHigh } }
        'Report-only'     { { $_.Applies -eq 'Yes' -and $_.ReportOnly -and $_.Blocks -and $_.AtHigh -and $_.Resources -notin 'None', 'Specific resources', 'Agents only' } }
        'Wrong resources' { { $_.Applies -eq 'Yes' -and $_.AgentsOnly -and $_.AtHigh } }
        'No effect'       { { $_.Applies -eq 'Yes' -and $_.NoEffect -and $_.AtHigh } }
        'Possible'        { { $_.Applies -eq 'Maybe' -and $_.Live -and $_.AtHigh } }
        default           { $null }
    }
    if (-not $match) { return '' }
    (@($Row.Policies | Where-Object $match | ForEach-Object { $_.Policy }) -join '; ')
}

# Agents with the same verdict and the same covering policies, counted together: the view of a whole tenant.
function Get-AgentCaGroups {
    param([object[]]$Rows)
    $verdict = { param($r) if ($r.Overall) { $r.Overall } else { $r.Kind } }
    @(Get-CaDistinctRows $Rows | Group-Object { '{0}|{1}' -f (& $verdict $_), (Get-AgentCaCovering $_) } | ForEach-Object {
        $first = $_.Group[0]
        [pscustomobject]@{ Verdict = (& $verdict $first); Agents = $_.Count; BlockedNow = @($_.Group | Where-Object { $_.BlockedNow }).Count; CoveredBy = (Get-AgentCaCovering $first) }
    } | Sort-Object @{ e = { $script:CaKindOrder[$_.Verdict] } }, @{ e = { -$_.Agents } })
}

function Get-AgentCaDetailRows {
    param([object]$Row)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Section, [string]$Item, [string]$Info) $out.Add([pscustomobject]@{ Section = $Section; Item = $Item; Info = $Info }) }
    & $add 'Verdict' $(if ($Row.Overall) { $Row.Overall } else { $Row.Kind }) $(if ($Row.Meaning) { $Row.Meaning } else { $Row.Verdict })
    if ($Row.AgentType) { & $add 'Agent' 'Type' $(if ($script:AgentKindNotes.ContainsKey($Row.AgentType)) { $script:AgentKindNotes[$Row.AgentType] } else { $Row.AgentType }) }
    & $add 'Agent' 'Entra risk now' $Row.EntraRisk
    if ($Row.TokensAfterRisk) { & $add 'Agent' 'Tokens after it was flagged' ('{0} token(s) were issued after Entra''s risk record last changed. The policy was off, did not cover the resource, or the change had not taken effect yet.' -f $Row.TokensAfterRisk) }
    foreach ($f in @($Row.Flows)) { if ($f) { & $add 'How it signs in' ('{0}: {1}' -f $f.Flow, $(if ($f.Grade) { $f.Grade } else { 'none' })) $f.Text } }
    foreach ($p in @($Row.Policies | Sort-Object @{ e = { -[int]$_.Live } }, Policy)) {
        $state = switch ($p.State) { 'enabled' { 'On' } 'enabledForReportingButNotEnforced' { 'Report-only' } 'disabled' { 'Off' } default { $p.State } }
        $note = if ($p.NoEffect) { ' It protects no resources, so it never applies.' }
                elseif ($p.Resources -eq 'Agents only') { ' It covers only tokens requested for an agent, not what the agent calls, so it is not counted as protection.' }
                elseif ($p.Partial) { ' It names specific resources (an MCP server block, for example), so it blocks the agent there only and is not counted as protection.' }
                else { '' }
        & $add 'Policies' $p.Policy ("{0}. Applies: {1} ({2}) Risk levels: {3}. Protects: {4}. Action: {5}.{6}" -f $state, $p.Applies, $p.Why, $p.RiskLevels, $p.Resources, $(if ($p.Blocks) { 'block' } else { 'not a block' }), $note)
    }
    if (-not @($Row.Policies).Count) { & $add 'Policies' '(none)' 'No Conditional Access policy targets this agent.' }
    $out.ToArray()
}

# ---------------------------------------------------------------------------------------------
# Agent users: which users interact with which agent over the last 7, 14 or 30 days, and whether each holds an Agent 365 or a
# Microsoft 365 E7 license. Interactions are the user-attributed agent events in Defender Advanced Hunting (CloudAppEvents),
# matched to a catalog agent through every id an agent appears under. Licenses come from each user's license details, which
# include licenses assigned through groups. Read-only.
# ---------------------------------------------------------------------------------------------
$script:AgentUserKql = @'
let agentRows = materialize(AgentsInfo
    | summarize arg_max(Timestamp, EntraAgentID, ObservabilityID, SourceAgentId, EntraBlueprintID, RawAgentInfo) by AgentId
    | extend r = todynamic(RawAgentInfo));
let inv = agentRows
    | project CatalogId = tolower(tostring(r.titleId)),
              Keys = pack_array(tolower(tostring(AgentId)), tolower(tostring(EntraAgentID)), tolower(tostring(ObservabilityID)),
                                tolower(tostring(SourceAgentId)), tolower(tostring(r.botId)))
    | mv-expand Key = Keys to typeof(string)
    | where isnotempty(Key) and isnotempty(CatalogId)
    | distinct CatalogId, Key;
let blueprints = agentRows
    | where isnotempty(EntraBlueprintID) and isnotempty(tostring(r.titleId))
    | summarize CatalogId = take_any(tolower(tostring(r.titleId))), Agents = dcount(AgentId) by Key = tolower(tostring(EntraBlueprintID))
    | where Agents == 1
    | project CatalogId, Key;
let ev = materialize(CloudAppEvents
    | where Timestamp > ago(30d)
    | where ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction")
    | where isnotempty(AccountObjectId)
    | extend d = todynamic(RawEventData)
    | extend EventId = tostring(d.Id),
             K = tolower(tostring(iff(ActionType == "InvokeAgent", d.TargetAgentId, d.AgentId))),
             P = tolower(tostring(iff(ActionType == "InvokeAgent", d.PlatformTargetAgentId, d.PlatformAgentId))),
             B = tolower(tostring(iff(ActionType == "InvokeAgent", d.TargetAgentBlueprintID, d.AgentBlueprintId)))
    | where isnotempty(EventId)
    | project Timestamp, AccountObjectId, AccountDisplayName, EventId, K, P, B);
let direct = materialize(union
    (ev | where isnotempty(K) | join kind=inner inv on $left.K == $right.Key),
    (ev | where isnotempty(P) | join kind=inner inv on $left.P == $right.Key));
union direct, (ev | join kind=leftanti direct on EventId | where isnotempty(B) | join kind=inner blueprints on $left.B == $right.Key)
| summarize arg_max(Timestamp, AccountObjectId, AccountDisplayName, CatalogId) by EventId
| summarize N7 = countif(Timestamp > ago(7d)), N14 = countif(Timestamp > ago(14d)), N30 = count(), Last = max(Timestamp), AccountName = take_any(AccountDisplayName)
    by CatalogId, AccountObjectId
| order by N30 desc
'@

# Interactions per agent and user over the last 30 days, with the counts for 7, 14 and 30 days.
function Get-AgentUserInteractions {
    $rows = Invoke-HuntingQuery -Query $script:AgentUserKql -Hint 'Check ThreatHunting.Read.All consent, an E5/Defender license, and that Security for AI is onboarded.'
    @($rows | ForEach-Object {
        [pscustomobject]@{
            CatalogId = ([string]$_.CatalogId).ToLowerInvariant(); UserId = [string]$_.AccountObjectId; Name = [string]$_.AccountName
            N7 = [int]$_.N7; N14 = [int]$_.N14; N30 = [int]$_.N30; Last = (ConvertTo-EndpointTime $_.Last)
        }
    })
}

# One user's Agent 365 or E7 license, from their license details (direct and group-assigned). A license counts unless its Agent 365
# plan is turned off. E7 is recognised by the SKU name, because the plans inside a bundle can change.
function Get-AgentLicenseState {
    param([object[]]$Details)
    $have = New-Object 'System.Collections.Generic.List[string]'
    $skus = New-Object 'System.Collections.Generic.List[string]'
    $off = New-Object 'System.Collections.Generic.List[string]'
    foreach ($d in @($Details)) {
        $part = [string]$d.skuPartNumber
        $plan = @($d.servicePlans | Where-Object { $_.servicePlanName -eq 'AGENT_365' })[0]
        $isE7 = $part -match '(?i)(^|[^a-z0-9])E7($|[^a-z0-9])'
        $isAgent = $part -match '(?i)AGENT_365'
        if (-not ($isE7 -or $isAgent -or $plan)) { continue }
        if ($plan -and [string]$plan.provisioningStatus -eq 'Disabled') { $off.Add($part); continue }
        $skus.Add($part)
        $label = if ($isE7) { 'E7' } elseif ($isAgent) { 'Agent 365' } else { "Agent 365 (in $part)" }
        if (-not $have.Contains($label)) { $have.Add($label) }
    }
    if ($have.Count) { [pscustomobject]@{ Has = $true; Label = ($have -join ' + '); Detail = ($skus -join ', ') } }
    elseif ($off.Count) { [pscustomobject]@{ Has = $false; Label = 'Agent 365 plan turned off'; Detail = ($off -join ', ') } }
    else { [pscustomobject]@{ Has = $false; Label = 'None'; Detail = '' } }
}

# Name, account type and license of each account that appears in the interactions. An id that is not a directory user (an agent
# identity, or an account that has been deleted) has no license to check.
function Get-AgentUserAccounts {
    param([string[]]$UserIds)
    $ids = @($UserIds | Where-Object { $_ } | Get-Distinct)
    $accounts = @{}
    if ($ids.Count -eq 0) { return $accounts }
    $requests = foreach ($id in $ids) {
        @{ id = "u:$id"; method = 'GET'; url = ('/users/{0}?$select=id,displayName,userPrincipalName,userType,accountEnabled' -f $id) }
        @{ id = "l:$id"; method = 'GET'; url = "/users/$id/licenseDetails" }
    }
    $res = Invoke-GraphBatch -Version v1.0 -Requests @($requests) -Activity 'Reading users and their licenses'
    foreach ($id in $ids) {
        $u = $res["u:$id"]; $l = $res["l:$id"]
        if ($u -and $u.Status -eq 200) {
            $b = $u.Body
            $lic = if ($l -and $l.Status -eq 200) { Get-AgentLicenseState @($l.Body.value) }
                   else { [pscustomobject]@{ Has = $null; Label = 'Unknown (license details could not be read)'; Detail = '' } }
            $kind = if ("$($b.'@odata.type')" -match 'agentUser') { 'Agent user' } elseif ([string]$b.userType -eq 'Guest') { 'Guest' } else { 'User' }
            $accounts[$id] = [pscustomobject]@{ Found = $true; Name = [string]$b.displayName; Upn = [string]$b.userPrincipalName; Kind = $kind
                                                Has = $lic.Has; License = $lic.Label; Detail = $lic.Detail }
        } else {
            $accounts[$id] = [pscustomobject]@{ Found = $false; Name = ''; Upn = ''; Kind = 'Not a directory user'; Has = $null; License = 'Not applicable'; Detail = '' }
        }
    }
    $accounts
}

# Everything for the last 30 days: one row per agent and user. -OnlyIds limits it to chosen catalog agents.
function Get-AgentUsersReport {
    param([object[]]$Packages, [string[]]$OnlyIds, [scriptblock]$OnStatus)
    $say = { param($m) if ($OnStatus) { & $OnStatus $m } }
    & $say 'Reading agent interactions from Microsoft Defender Advanced Hunting...'
    $inter = @(Get-AgentUserInteractions)
    if ($OnlyIds) { $keep = @($OnlyIds | ForEach-Object { ([string]$_).ToLowerInvariant() }); $inter = @($inter | Where-Object { $keep -contains $_.CatalogId }) }
    $byId = @{}
    foreach ($p in @($Packages)) { $byId[([string]$p.id).ToLowerInvariant()] = $p }
    & $say ('Reading {0} account(s) and their licenses...' -f @($inter | ForEach-Object { $_.UserId } | Get-Distinct).Count)
    $accounts = Get-AgentUserAccounts -UserIds @($inter | ForEach-Object { $_.UserId })
    $rows = foreach ($i in $inter) {
        $a = $accounts[$i.UserId]; $p = $byId[$i.CatalogId]
        [pscustomobject]@{
            Agent = $(if ($p) { [string]$p.displayName } else { $i.CatalogId }); AgentId = $(if ($p) { [string]$p.id } else { $i.CatalogId })
            User = $(if ($a.Name) { $a.Name } else { $i.Name }); Upn = $a.Upn; UserId = $i.UserId; Kind = $a.Kind
            Interactions = $i.N30; N7 = $i.N7; N14 = $i.N14; N30 = $i.N30; Last = $i.Last
            Licensed = $(if ($a.Has -eq $true) { 'Yes' } elseif ($a.Has -eq $false) { 'No' } else { 'n/a' })
            HasLicense = $a.Has; License = $a.License; LicenseDetail = $a.Detail
        }
    }
    [pscustomobject]@{ Rows = @($rows) }
}

# The rows of chosen catalog agents (by AgentId), or every row when none is chosen. A row tied to no agent belongs to none.
function Select-ChosenAgentRows {
    param([object[]]$Rows, [string[]]$OnlyIds)
    $only = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $OnlyIds) { if ($id) { [void]$only.Add($id) } }
    @(foreach ($r in $Rows) { if (-not $only.Count -or ($r.AgentId -and $only.Contains([string]$r.AgentId))) { $r } })
}

# The rows of one period (7, 14 or 30 days): users with at least one interaction in it, the count for that period in Interactions,
# optionally only users without an Agent 365 or E7 license, or whose agent, name or account contains the text.
function Select-AgentUserRows {
    param([object[]]$Rows, [ValidateSet(7, 14, 30)][int]$Days = 30, [switch]$UnlicensedOnly, [string]$Text)
    $col = "N$Days"
    $picked = foreach ($r in @($Rows)) {
        if ($r.$col -le 0) { continue }
        if ($UnlicensedOnly -and $r.HasLicense -ne $false) { continue }
        if ($Text -and ("$($r.Agent) $($r.User) $($r.Upn)").IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $copy = $r | Select-Object *
        $copy.Interactions = [int]$r.$col
        $copy
    }
    @($picked | Sort-Object Agent, @{ e = { -$_.Interactions } }, User)
}

# Counts for a set of rows. Accounts that are not directory users are counted apart, since they hold no license.
function Get-AgentUserSummary {
    param([object[]]$Rows)
    $all = @($Rows)
    $people = @($all | Where-Object { $_.Kind -ne 'Not a directory user' })
    $without = @($people | Where-Object { $_.HasLicense -eq $false })
    [pscustomobject]@{
        Interactions = [int](@($all | ForEach-Object { $_.Interactions }) | Measure-Object -Sum).Sum
        Agents = @($all | ForEach-Object { $_.AgentId } | Get-Distinct).Count
        Users = @($people | ForEach-Object { $_.UserId } | Get-Distinct).Count
        OtherAccounts = @($all | Where-Object { $_.Kind -eq 'Not a directory user' } | ForEach-Object { $_.UserId } | Get-Distinct).Count
        Unlicensed = @($without | ForEach-Object { $_.UserId } | Get-Distinct).Count
        UnlicensedNames = @($without | ForEach-Object { if ($_.Upn) { $_.Upn } else { $_.User } } | Get-Distinct)
    }
}

# One line per agent: how many users, how many interactions, how many of those users have no Agent 365 or E7 license.
function Get-AgentUserByAgent {
    param([object[]]$Rows)
    @($Rows | Group-Object AgentId | ForEach-Object {
        $g = @($_.Group)
        [pscustomobject]@{
            Agent = $g[0].Agent; Users = @($g | ForEach-Object { $_.UserId } | Get-Distinct).Count
            Interactions = [int](@($g | ForEach-Object { $_.Interactions }) | Measure-Object -Sum).Sum
            Unlicensed = @($g | Where-Object { $_.HasLicense -eq $false } | ForEach-Object { $_.UserId } | Get-Distinct).Count
        }
    } | Sort-Object @{ e = { -$_.Interactions } }, Agent)
}

# ---------------------------------------------------------------------------------------------
# Purview policy hits per agent: which Data Loss Prevention rules matched, and which Data Loss Prevention or Insider Risk alerts were
# raised, tied to the agent they concern. What a hit names decides how it is tied: a DLP match can carry the agent's application id,
# and a hit on an agent's own user account leads back to the agent through that account's parent identity. A hit that names only a
# person stays unattributed and is counted as such. Communication Compliance has no source here. This is evidence of what fired,
# not the policy definitions. Read-only.
# ---------------------------------------------------------------------------------------------
$script:AgentKeyKql = @'
AgentsInfo
| summarize arg_max(Timestamp, *) by AgentId
| extend r = todynamic(RawAgentInfo)
| project CatalogId = tolower(tostring(r.titleId)),
          Keys = pack_array(tolower(tostring(AgentId)), tolower(tostring(EntraAgentID)), tolower(tostring(EntraBlueprintID)),
                            tolower(tostring(ObservabilityID)), tolower(tostring(SourceAgentId)), tolower(tostring(r.botId)))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key) and isnotempty(CatalogId)
| distinct CatalogId, Key
'@

$script:DlpMatchKql = @'
CloudAppEvents
| where Timestamp > ago(30d) and ActionType =~ "DLPRuleMatch"
| extend d = todynamic(RawEventData)
| mv-expand p = d.PolicyDetails
| mv-expand rule = p.Rules
| project Timestamp, Workload = tostring(d.Workload), Loc = tostring(d.Location), App = tolower(tostring(d.ApplicationName)), AccountObjectId, AccountDisplayName,
          Item = tostring(d.ItemMetadata.Name), ItemPath = tostring(d.ItemMetadata.Path),
          PolicyId = tostring(p.PolicyId), Policy = tostring(p.PolicyName), Rule = tostring(rule.RuleName), Severity = tostring(rule.Severity), Actions = tostring(rule.Actions)
| summarize N7 = countif(Timestamp > ago(7d)), N14 = countif(Timestamp > ago(14d)), N30 = count(), Last = max(Timestamp), User = take_any(AccountDisplayName),
            Items = make_set(Item, 3), ItemPath = take_any(ItemPath), Loc = take_any(Loc)
    by Workload, App, AccountObjectId, PolicyId, Policy, Rule, Severity, Actions
'@

# Every id an agent appears under, mapped to the catalog agent it belongs to. A key that belongs to several agents (a blueprint they
# share) is kept with all of them, so that it can be recognised as ambiguous.
function Get-AgentKeyMap {
    $rows = Invoke-HuntingQuery -Query $script:AgentKeyKql -Hint 'Check ThreatHunting.Read.All consent and that Security for AI is onboarded.'
    $by = @{}
    foreach ($r in $rows) {
        $k = ([string]$r.Key).ToLowerInvariant(); $c = ([string]$r.CatalogId).ToLowerInvariant()
        if (-not $by.ContainsKey($k)) { $by[$k] = New-Object 'System.Collections.Generic.HashSet[string]' }
        [void]$by[$k].Add($c)
    }
    $by
}

# The one catalog agent a key stands for, or an empty string when it stands for none or for several.
function Get-KeyAgent {
    param([hashtable]$KeyMap, [string]$Key)
    $k = ([string]$Key).ToLowerInvariant()
    if ($k -and $KeyMap.ContainsKey($k) -and $KeyMap[$k].Count -eq 1) { @($KeyMap[$k])[0] } else { '' }
}

# Every agent user account with its parent identity, in pages of 999.
function Get-AgentUsers {
    , @(Get-GraphAll -Uri 'https://graph.microsoft.com/beta/users/microsoft.graph.agentUser?$select=id,displayName,identityParentId&$top=999')
}

# Agent user accounts, each with the ids that lead back to its agent: the parent identity, that identity's application id and its blueprint.
function Get-AgentUserMap {
    $users = Get-AgentUsers
    $parents = @($users | ForEach-Object { [string]$_.identityParentId } | Where-Object { $_ } | Get-Distinct)
    $sp = if ($parents.Count) { Invoke-GraphBatch -Version beta -Requests @($parents | ForEach-Object { @{ id = $_; method = 'GET'; url = ('/servicePrincipals/{0}?$select=id,appId,agentIdentityBlueprintId' -f $_) } }) } else { @{} }
    $map = @{}
    foreach ($u in $users) {
        $r = $sp[[string]$u.identityParentId]
        $b = if ($r -and $r.Status -eq 200) { $r.Body } else { $null }
        $keys = @([string]$u.identityParentId, $(if ($b) { [string]$b.appId }), $(if ($b) { [string]$b.agentIdentityBlueprintId })) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }
        $map[([string]$u.id).ToLowerInvariant()] = [pscustomobject]@{ Name = [string]$u.displayName; Keys = @($keys) }
    }
    $map
}

# Tie a hit to a catalog agent: by the application id it names, else by an agent user account among the accounts it names.
function Resolve-HitAgent {
    param([hashtable]$KeyMap, [hashtable]$UserMap, [string]$AppKey, [string[]]$UserIds)
    $a = Get-KeyAgent $KeyMap $AppKey
    if ($a) { return [pscustomobject]@{ CatalogId = $a; Via = 'application id' } }
    foreach ($id in @($UserIds)) {
        $u = $UserMap[([string]$id).ToLowerInvariant()]
        if (-not $u) { continue }
        foreach ($k in $u.Keys) {
            $a = Get-KeyAgent $KeyMap $k
            if ($a) { return [pscustomobject]@{ CatalogId = $a; Via = 'agent user' } }
        }
    }
    $null
}



function Get-DlpMatchHits {
    $rows = Invoke-HuntingQuery -Query $script:DlpMatchKql -Hint 'Check ThreatHunting.Read.All consent and that the Microsoft 365 audit feed reaches Defender.'
    @($rows | ForEach-Object {
        [pscustomobject]@{
            Workload = [string]$_.Workload; Where = (Get-PolicyWhereText -Location ([string]$_.Loc) -Workload ([string]$_.Workload))
            App = [string]$_.App; UserId = [string]$_.AccountObjectId; User = [string]$_.User
            Item = (@($_.Items | Where-Object { $_ } | ForEach-Object { [string]$_ } | Get-Distinct) -join '; '); ItemPath = [string]$_.ItemPath
            PolicyId = [string]$_.PolicyId; Policy = [string]$_.Policy; Rule = [string]$_.Rule; Severity = [string]$_.Severity
            Actions = (([string]$_.Actions -replace '[\[\]"]', '') -replace ',', ', ')
            N7 = [int]$_.N7; N14 = [int]$_.N14; N30 = [int]$_.N30; Last = (ConvertTo-EndpointTime $_.Last)
        }
    })
}

# Where a hit happened, in words: the location the event names, else the workload.
function Get-PolicyWhereText {
    param([string]$Location, [string]$Workload)
    $names = @{ 'Copilot.M365' = 'Microsoft 365 Copilot'; 'MicrosoftTeams' = 'Microsoft Teams'; 'SharePoint' = 'SharePoint'; 'OneDrive' = 'OneDrive'; 'Exchange' = 'Exchange email'; 'ExtendedApplications' = 'AI application' }
    $k = if ($Location) { $Location } else { $Workload }
    if ($k -and $names.ContainsKey($k)) { $names[$k] } else { $k }
}

# What a DLP rule did, in words, from the actions the event lists. An alert is itself the action.
function Get-PolicyActionText {
    param([string]$Actions, [string]$Source)
    if ($Source -and $Source -ne 'DLP match') { return 'Raised an alert' }
    $map = @{ 'GenerateAlert' = 'raised an alert'; 'RestrictAccess' = 'blocked access'; 'BlockAccess' = 'blocked access'; 'NotifyUser' = 'notified the user'
              'GenerateIncidentReport' = 'sent an incident report'; 'AuditOnly' = 'audited only'; 'SetAuditOnly' = 'audited only' }
    $parts = @(($Actions -split '\s*,\s*') | Where-Object { $_ } | ForEach-Object { if ($map.ContainsKey($_)) { $map[$_] } else { $_ } })
    if ($parts.Count -eq 0) { return 'Matched, no action recorded' }
    $s = $parts -join ', '
    $s.Substring(0, 1).ToUpperInvariant() + $s.Substring(1)
}

# How a hit was tied to its agent, in words.
function Get-PolicyHitTiedText {
    param([string]$Via)
    switch ($Via) { 'application id' { 'App id on the event' } 'agent user' { 'Agent''s own user account' } default { 'Not tied to an agent' } }
}

# One alert in the few fields that matter: where it came from, the policy it names, and the accounts and applications it concerns.
function ConvertTo-PurviewAlert {
    param($Alert)
    $evidence = @($Alert.evidence)
    $users = @($evidence | Where-Object { "$($_.'@odata.type')" -like '*userEvidence' } | ForEach-Object { $_.userAccount } | Where-Object { $_ })
    $apps = @($evidence | Where-Object { "$($_.'@odata.type')" -like '*cloudApplicationEvidence' } | ForEach-Object { [string]$_.appId } | Where-Object { $_ })
    [pscustomobject]@{
        Source = $(if ('microsoftInsiderRiskManagement' -in @([string]$Alert.serviceSource, [string]$Alert.detectionSource)) { 'Insider Risk alert' } else { 'DLP alert' })
        Title = [string]$Alert.title; PolicyId = [string]$Alert.alertPolicyId; Severity = ([string]$Alert.severity); Status = [string]$Alert.status
        Category = [string]$Alert.category; Link = [string]$Alert.alertWebUrl
        Created = (ConvertTo-EndpointTime $Alert.createdDateTime)
        UserIds = @($users | ForEach-Object { [string]$_.azureAdUserId } | Where-Object { $_ })
        User = (@($users | ForEach-Object { if ($_.userPrincipalName) { [string]$_.userPrincipalName } else { [string]$_.accountName } } | Where-Object { $_ }) -join '; ')
        AppIds = $apps
    }
}

function New-PolicyHitRow {
    param([string]$Agent, [string]$AgentId, [string]$Via, [string]$Source, [string]$Policy, [string]$Rule, [string]$Severity, [string]$Actions, [string]$Workload, [string]$User, [int]$N7, [int]$N14, [int]$N30, $Last,
          [string]$App = '', [string]$Item = '', [string]$ItemPath = '', [string]$Where = '', [string]$Link = '')
    [pscustomobject]@{ Agent = $Agent; AgentId = $AgentId; App = $App; Via = $Via; Tied = (Get-PolicyHitTiedText $Via); Source = $Source; Policy = $Policy; Rule = $Rule; Severity = $Severity
                       Actions = $Actions; Did = (Get-PolicyActionText $Actions $Source); Workload = $Workload; Where = $Where; Item = $Item; ItemPath = $ItemPath; Link = $Link
                       User = $User; Hits = $N30; N7 = $N7; N14 = $N14; N30 = $N30; Last = $Last }
}

# One hit as a few short lines, for a terminal of any width.
function Format-PolicyHitLines {
    param([object]$Row)
    $head = if ($Row.Rule) { '{0} / {1}' -f $Row.Policy, $Row.Rule } else { [string]$Row.Policy }
    $last = if ($Row.Last) { ([datetime]$Row.Last).ToString('yyyy-MM-dd') } else { 'unknown' }
    $bits = @($Row.Did, $Row.Where, $(if ($Row.Item) { "item: $($Row.Item)" }), $(if ($Row.User) { "person: $($Row.User)" }), ('{0} hit(s), last {1}' -f $Row.Hits, $last)) | Where-Object { $_ }
    $lines = @(('  [{0}] {1}' -f $Row.Source, $head), ('      ' + ($bits -join '  |  ')))
    if (-not $Row.AgentId -and $Row.App) { $lines += ('      application id: {0}' -f $Row.App) }
    $lines
}
# Everything known about one row, for the pane under the grid.
function Get-PolicyHitDetailRows {
    param([object]$Row)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Section, [string]$Item, [string]$Info) if ($Info) { $out.Add([pscustomobject]@{ Section = $Section; Item = $Item; Info = $Info }) } }
    if ($Row.AgentId) {
        & $add 'Agent' 'Agent' $Row.Agent
        & $add 'Agent' 'Catalog id' $Row.AgentId
        $why = switch ($Row.Via) {
            'application id' { "The event carries the application id $($Row.App), which Defender's agent inventory maps to this agent." }
            'agent user' { 'The hit is on the agent''s own user account, whose parent identity leads to this agent.' }
            default { '' }
        }
        & $add 'Agent' 'How it is tied' $why
    } else {
        & $add 'Agent' 'Agent' '(not tied to an agent)'
        & $add 'Agent' 'Why' $(if ($Row.User) { "The event names only a person ($($Row.User)), so no agent can be named." } else { 'The event names no agent.' })
        & $add 'Agent' 'Application id' $(if ($Row.App) { "$($Row.App). No agent in Defender's inventory carries it; it may be an agent Defender does not list." } else { '' })
    }
    & $add 'Policy' 'Policy' $Row.Policy
    & $add 'Policy' 'Rule' $Row.Rule
    & $add 'Policy' 'What it did' $(if ($Row.Source -eq 'DLP match' -and $Row.Actions) { '{0} ({1})' -f $Row.Did, $Row.Actions } else { $Row.Did })
    & $add 'Policy' 'Severity' $(if ($Row.Severity) { $Row.Severity } else { 'Not recorded on this match' })
    & $add 'Hit' 'Source' $Row.Source
    & $add 'Hit' 'Where' $Row.Where
    & $add 'Hit' 'Item' $(if ($Row.ItemPath) { '{0}  ({1})' -f $Row.Item, $Row.ItemPath } else { $Row.Item })
    & $add 'Hit' 'Person' $Row.User
    & $add 'Hit' 'Hits' ('{0} in the last 7 days, {1} in 14, {2} in 30' -f $Row.N7, $Row.N14, $Row.N30)
    & $add 'Hit' 'Last hit' (Format-When $Row.Last)
    $look = if ($Row.Link) { "Open the newest alert: $($Row.Link)" }
            elseif ($Row.Policy) { "Microsoft Purview portal, Data loss prevention, Activity explorer or Alerts: filter on the policy '$($Row.Policy)'." }
            else { '' }
    & $add 'Where to look' 'Purview or Defender' $look
    $out.ToArray()
}

# Everything for the last 30 days. Each hit is tied to an agent where it can be; the rest carry no agent. Rows holds the hits of the
# chosen agents when -OnlyIds is given; AllRows always holds every hit, for the tenant-wide context.
function Get-AgentPolicyHitsReport {
    param([object[]]$Packages, [string[]]$OnlyIds, [scriptblock]$OnStatus)
    $say = { param($m) if ($OnStatus) { & $OnStatus $m } }
    & $say 'Reading the ids agents appear under from Microsoft Defender...'
    $keyMap = Get-AgentKeyMap
    & $say 'Reading agent user accounts...'
    $userMap = @{}; $userNote = ''
    try { $userMap = Get-AgentUserMap } catch { $userNote = 'Agent user accounts could not be read, so hits on them are not tied to an agent: ' + $_.Exception.Message }
    & $say 'Reading DLP rule matches...'
    $dlp = @(Get-DlpMatchHits)
    & $say 'Reading DLP and Insider Risk alerts...'
    $alerts = @(Get-PurviewAlerts)
    $byId = @{}
    foreach ($p in @($Packages)) { $byId[([string]$p.id).ToLowerInvariant()] = $p }
    $name = { param($cid) if ($cid -and $byId.ContainsKey($cid)) { [string]$byId[$cid].displayName } elseif ($cid) { $cid } else { '' } }
    $idOf = { param($cid) if ($cid -and $byId.ContainsKey($cid)) { [string]$byId[$cid].id } else { $cid } }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($h in $dlp) {
        $w = Resolve-HitAgent -KeyMap $keyMap -UserMap $userMap -AppKey $h.App -UserIds @($h.UserId)
        $cid = if ($w) { $w.CatalogId } else { '' }
        $rows.Add((New-PolicyHitRow -Agent (& $name $cid) -AgentId (& $idOf $cid) -Via $(if ($w) { $w.Via } else { '' }) -Source 'DLP match' -Policy $h.Policy -Rule $h.Rule -Severity $h.Severity -Actions $h.Actions -Workload $h.Workload -User $h.User `
            -N7 $h.N7 -N14 $h.N14 -N30 $h.N30 -Last $h.Last -App $h.App -Item $h.Item -ItemPath $h.ItemPath -Where $h.Where))
    }
    $now = Get-Date
    $tagged = foreach ($a in $alerts) {
        $w = Resolve-HitAgent -KeyMap $keyMap -UserMap $userMap -AppKey ([string]@($a.AppIds)[0]) -UserIds @($a.UserIds)
        if (-not $w) { foreach ($app in @($a.AppIds | Select-Object -Skip 1)) { $w = Resolve-HitAgent -KeyMap $keyMap -UserMap $userMap -AppKey $app -UserIds @(); if ($w) { break } } }
        [pscustomobject]@{ Alert = $a; CatalogId = $(if ($w) { $w.CatalogId } else { '' }); Via = $(if ($w) { $w.Via } else { '' }) }
    }
    foreach ($g in @($tagged | Group-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.Alert.Source, $_.Alert.Title, $_.Alert.Severity, $_.CatalogId, $_.Alert.User })) {
        $f = @($g.Group)[0]; $when = @($g.Group | ForEach-Object { $_.Alert.Created } | Where-Object { $_ })
        $newest = @($g.Group | Sort-Object { $_.Alert.Created } -Descending)[0].Alert
        $age = { param($days) @($when | Where-Object { $_ -gt $now.AddDays(-$days) }).Count }
        $rows.Add((New-PolicyHitRow -Agent (& $name $f.CatalogId) -AgentId (& $idOf $f.CatalogId) -Via $f.Via -Source $f.Alert.Source -Policy $f.Alert.Title -Rule '' -Severity $f.Alert.Severity -Actions '' -Workload '' -User $f.Alert.User `
            -N7 (& $age 7) -N14 (& $age 14) -N30 $g.Count -Last ($when | Sort-Object -Descending | Select-Object -First 1) -App ([string]@($f.Alert.AppIds)[0]) -Where $newest.Category -Link $newest.Link))
    }
    $all = $rows.ToArray()
    [pscustomobject]@{ Rows = @(Select-ChosenAgentRows -Rows $all -OnlyIds $OnlyIds); AllRows = $all; Note = $userNote; AlertCount = $alerts.Count }
}

# DLP and Insider Risk alerts of the last 30 days from the Microsoft Graph alerts API. Insider Risk is a newer member of the
# source list, which the service matches and returns only when the request asks for such members.
function Get-PurviewAlerts {
    $since = (Get-Date).ToUniversalTime().AddDays(-30).ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($src in 'dataLossPrevention', 'microsoftInsiderRiskManagement') {
        $uri = ('https://graph.microsoft.com/v1.0/security/alerts_v2?$filter=serviceSource eq ''{0}'' and createdDateTime ge {1}&$top=100' -f $src, $since)
        foreach ($a in (Get-GraphAll -Uri $uri -Headers @{ Prefer = 'include-unknown-enum-members' })) { ConvertTo-PurviewAlert $a }
    }
}



# The rows of one period (7, 14 or 30 days) with the count for that period in Hits; optionally only the hits tied to an agent, or
# those whose agent, policy, rule or user contains the text.
function Select-PolicyHitRows {
    param([object[]]$Rows, [ValidateSet(7, 14, 30)][int]$Days = 30, [switch]$AttributedOnly, [string]$Text)
    $col = "N$Days"
    $picked = foreach ($r in @($Rows)) {
        if ($r.$col -le 0) { continue }
        if ($AttributedOnly -and -not $r.AgentId) { continue }
        if ($Text -and ("$($r.Agent) $($r.Policy) $($r.Rule) $($r.User) $($r.Source)").IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $copy = $r | Select-Object *
        $copy.Hits = [int]$r.$col
        $copy
    }
    @($picked | Sort-Object @{ e = { if ($_.AgentId) { 0 } else { 1 } } }, Agent, Source, @{ e = { -$_.Hits } }, Policy)
}

# The rows a Policy hits view lists: the hits tied to an agent, or every hit with -All. When no hit in the period is tied to an
# agent, the hits that name only a person are listed instead, so the view is not left empty.
function Select-PolicyHitView {
    param([object[]]$Rows, [ValidateSet(7, 14, 30)][int]$Days = 30, [switch]$All, [string]$Text)
    $every = @(Select-PolicyHitRows -Rows $Rows -Days $Days -Text $Text)
    $tied = @($every | Where-Object { $_.AgentId })
    $fallback = [bool](-not $All -and -not $tied.Count -and $every.Count)
    [pscustomobject]@{ Rows = $(if ($All -or $fallback) { $every } else { $tied }); Fallback = $fallback }
}

# Totals for a set of rows: hits by source, the agents they are tied to, and the hits that name only a person.
function Get-PolicyHitSummary {
    param([object[]]$Rows)
    $all = @($Rows)
    $sum = { param($set) [int](@($set | ForEach-Object { $_.Hits }) | Measure-Object -Sum).Sum }
    [pscustomobject]@{
        DlpMatches = (& $sum @($all | Where-Object { $_.Source -eq 'DLP match' }))
        DlpAlerts = (& $sum @($all | Where-Object { $_.Source -eq 'DLP alert' }))
        InsiderRisk = (& $sum @($all | Where-Object { $_.Source -eq 'Insider Risk alert' }))
        Agents = @($all | Where-Object { $_.AgentId } | ForEach-Object { $_.AgentId } | Get-Distinct).Count
        Unattributed = (& $sum @($all | Where-Object { -not $_.AgentId }))
        Total = (& $sum $all)
    }
}

# One line per agent: its hits by source, how many policies they came from and when the last one was.
function Get-PolicyHitsByAgent {
    param([object[]]$Rows)
    @($Rows | Where-Object { $_.AgentId } | Group-Object AgentId | ForEach-Object {
        $g = @($_.Group)
        $n = { param($s) [int](@($g | Where-Object { $_.Source -eq $s } | ForEach-Object { $_.Hits }) | Measure-Object -Sum).Sum }
        [pscustomobject]@{
            Agent = $g[0].Agent; DlpMatches = (& $n 'DLP match'); DlpAlerts = (& $n 'DLP alert'); InsiderRisk = (& $n 'Insider Risk alert')
            Policies = @($g | ForEach-Object { $_.Policy } | Get-Distinct).Count; Last = (@($g | ForEach-Object { $_.Last } | Where-Object { $_ }) | Sort-Object -Descending | Select-Object -First 1)
        }
    } | Sort-Object @{ e = { -($_.DlpMatches + $_.DlpAlerts + $_.InsiderRisk) } }, Agent)
}

# Defender alerts that concern agents, one row per alert. An alert is tied to an agent through the agent entity it carries, or through
# the Azure AI resource behind a Foundry agent. An alert whose agent Defender's inventory does not list is kept, named by what the
# alert itself says.
$script:AgentAlertKql = @'
let agents = materialize(AgentsInfo | summarize arg_max(Timestamp, EntraAgentID, ObservabilityID, SourceAgentId, RawAgentInfo) by AgentId | extend r = todynamic(RawAgentInfo));
let keys = agents
    | project CatalogId = tolower(tostring(r.titleId)),
              Keys = pack_array(tolower(tostring(AgentId)), tolower(tostring(EntraAgentID)), tolower(tostring(ObservabilityID)), tolower(tostring(SourceAgentId)), tolower(tostring(r.botId)))
    | mv-expand Key = Keys to typeof(string)
    | where isnotempty(Key) and isnotempty(CatalogId)
    | distinct CatalogId, Key;
let resources = agents
    | where tostring(SourceAgentId) startswith "/subscriptions/"
    | extend ResourceID = tolower(extract(@"(?i)^(/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.cognitiveservices/accounts/[^/]+)", 1, tostring(SourceAgentId)))
    | project CatalogId = tolower(tostring(r.titleId)), ResourceID
    | where isnotempty(CatalogId) and isnotempty(ResourceID)
    | distinct CatalogId, ResourceID;
let evidence = materialize(AlertEvidence | where Timestamp > ago(30d) and EntityType in ("AIAgent", "CloudResource") | project AlertId, EntityType, AdditionalFields, ResourceID);
let byEntity = evidence
    | where EntityType == "AIAgent"
    | extend af = parse_json(AdditionalFields), K = tolower(tostring(parse_json(AdditionalFields).AgentId))
    | join kind=leftouter keys on $left.K == $right.Key
    | project AlertId, CatalogId = coalesce(CatalogId, ""), AgentKey = K, Label = tostring(coalesce(af.AgentName, af.agentName, K)), Via = "Agent entity";
let byResource = evidence
    | where EntityType == "CloudResource" and isnotempty(ResourceID)
    | extend ResourceID = tolower(ResourceID)
    | join kind=inner resources on ResourceID
    | project AlertId, CatalogId, AgentKey = "", Label = "", Via = "Azure AI resource";
union byEntity, byResource
| summarize Via = min(Via), Label = take_any(Label), AgentKey = take_any(AgentKey) by AlertId, CatalogId
| join kind=inner (AlertInfo | where Timestamp > ago(30d) | summarize arg_max(Timestamp, *) by AlertId) on AlertId
| project Timestamp, AlertId, CatalogId, AgentKey, Label, Title, Severity, Category, ServiceSource, DetectionSource, Via
| order by Timestamp desc
'@

function Get-AgentDefenderAlerts {
    param([object[]]$Packages, [scriptblock]$OnStatus)
    if ($OnStatus) { & $OnStatus 'Reading Defender alerts that concern agents...' }
    $rows = Invoke-HuntingQuery -Query $script:AgentAlertKql -Hint 'Check ThreatHunting.Read.All consent and that Security for AI is onboarded.'
    # Defender's inventory names the catalog entry for most alerts; for the rest, the agent id on the alert can match another
    # of the entry's ids, such as its manifest id.
    $byKey = @{}
    foreach ($p in @($Packages)) { foreach ($k in (Get-PackageKeys $p)) { if (-not $byKey.ContainsKey($k)) { $byKey[$k] = $p } } }
    $tenant = [string](Get-MgContext).TenantId
    @($rows | ForEach-Object {
        $cid = ([string]$_.CatalogId).ToLowerInvariant()
        $pk = $null
        foreach ($k in @($cid) + @(Get-AgentKeyForms ([string]$_.AgentKey))) { if ($k -and $byKey.ContainsKey($k)) { $pk = $byKey[$k]; break } }
        [pscustomobject]@{
            Time = (ConvertTo-EndpointTime $_.Timestamp); AlertId = [string]$_.AlertId
            Agent = $(if ($pk) { [string]$pk.displayName } elseif ($_.Label) { [string]$_.Label } else { $cid })
            AgentId = $(if ($pk) { [string]$pk.id } else { '' }); InInventory = [bool]$pk
            Title = [string]$_.Title; Severity = [string]$_.Severity; Category = [string]$_.Category
            Source = (@([string]$_.ServiceSource, [string]$_.DetectionSource | Where-Object { $_ } | Get-Distinct) -join ' / ')
            Via = [string]$_.Via
            Link = $(if ($_.AlertId) { 'https://security.microsoft.com/alerts/{0}{1}' -f $_.AlertId, $(if ($tenant) { "?tid=$tenant" } else { '' }) } else { '' })
        }
    })
}

# The alerts of one period, at or above a severity, optionally for chosen agents only or matching a text, worst and newest first.
function Select-AgentAlertRows {
    param([object[]]$Rows, [ValidateSet(7, 14, 30)][int]$Days = 30, [ValidateSet('Informational', 'Low', 'Medium', 'High')][string]$MinSeverity = 'Informational', [string[]]$OnlyIds, [string]$Text)
    $since = (Get-Date).AddDays(-$Days)
    $min = Get-SevRank $MinSeverity
    $only = @($OnlyIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $picked = foreach ($r in @($Rows)) {
        if (-not $r.Time -or $r.Time -lt $since) { continue }
        if ((Get-SevRank $r.Severity) -lt $min) { continue }
        if ($only.Count -and (-not $r.AgentId -or $only -notcontains $r.AgentId.ToLowerInvariant())) { continue }
        if ($Text -and ("$($r.Agent) $($r.Title) $($r.Category) $($r.Source)").IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $r
    }
    @($picked | Sort-Object @{ e = { -(Get-SevRank $_.Severity) } }, @{ e = { $_.Time }; Descending = $true })
}

function Get-AgentAlertDetailRows {
    param([object]$Row)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Section, [string]$Item, [string]$Info) if ($Info) { $out.Add([pscustomobject]@{ Section = $Section; Item = $Item; Info = $Info }) } }
    & $add 'Alert' 'Title' $Row.Title
    & $add 'Alert' 'Severity' $Row.Severity
    & $add 'Alert' 'Category' $Row.Category
    & $add 'Alert' 'Source' $Row.Source
    & $add 'Alert' 'Raised' (Format-When $Row.Time)
    & $add 'Alert' 'Alert id' $Row.AlertId
    & $add 'Agent' 'Agent' $Row.Agent
    & $add 'Agent' 'Catalog id' $Row.AgentId
    & $add 'Agent' 'How it is tied' $(switch ($Row.Via) { 'Agent entity' { 'The alert carries this agent as an entity.' } 'Azure AI resource' { 'The alert names the Azure AI resource this Foundry agent runs on.' } default { '' } })
    & $add 'Agent' 'In the inventory' $(if ($Row.InInventory) { 'Yes' } else { 'No: Defender''s agent inventory does not list this agent, so it is named as the alert names it.' })
    & $add 'Where to look' 'Defender portal' $Row.Link
    $out.ToArray()
}

# ---------------------------------------------------------------------------------------------
# MCP access: which agent may reach which MCP server, which servers it sets up and which it calls, and a block for one agent
# and one server. Agent 365's Tools registry, and its Block switch that applies to every agent at once, have no public API, so
# this view joins three other sources:
#   - Entra permissions. Each Microsoft MCP server is its own application with the delegated scope Tools.ListInvoke.All.
#     Agents set up before that hold shared scopes (McpServers.<Name>.All) on the one "Agent Tools" application. A grant to a
#     blueprint reaches the blueprint's agent identities only when the blueprint lists that application as inheritable.
#   - Defender's agent inventory (AgentsInfo): the MCP servers each agent sets up.
#   - Defender's audit events (CloudAppEvents): the tool calls each agent made, through the Agent 365 tooling gateway, the SDK or
#     a Power Platform connector.
# The block is a Conditional Access policy whose only resource is the server's Entra application. Entra does not accept agent
# identities and agent user accounts in one policy, so each server gets one policy for each, in each mode (on and report-only).
# Policies made by hand are read, never changed.
# ---------------------------------------------------------------------------------------------
$script:AgentToolsAppId = 'ea9ffc3e-8a23-4a7d-836d-234d7c7565c1'
$script:McpBlockPrefix = 'Agent365 Bulk Actions: block MCP server '
# Microsoft's own MCP server applications, the same in every tenant. Knowing them lets a server that no agent holds a permission
# for still be named and blocked.
$script:McpServerApps = [ordered]@{
    mail = '16b1878d-62c7-4009-aa25-68989d63bbad'; calendar = '910333d2-47e9-43ca-981f-6df2f4531ef4'; teams = 'ce5029ee-c1d3-45c0-bdcc-efb5a4245687'
    sharepoint = '292cff14-c0e8-4116-9e3b-99934ae05766'; onedrive = 'b0b2a2bb-6361-4549-a00c-a018417eb8e2'; word = 'c2d0c2b6-8013-4346-9f8b-b81d3b754a29'
    copilot = 'ab7c82de-7946-4454-ac28-70249d17c95e'; windows365foragents = 'da81128c-e5b5-4f9e-8d89-50d906f107c5'
}
# Other names the same server goes by in Defender's inventory, the audit events and the shared scopes.
$script:McpAliases = @{
    outlookmail = 'mail'; email = 'mail'; outlookcalendar = 'calendar'; user = 'me'; userprofile = 'me'; copilotchat = 'copilot'; copilotsearch = 'copilot'
    odsp = 'onedrivesharepoint'; sharepointandonedrive = 'onedrivesharepoint'; admincenter = 'admin'
}
$script:McpLabels = @{
    mail = 'Mail'; calendar = 'Calendar'; teams = 'Teams'; sharepoint = 'SharePoint'; onedrive = 'OneDrive'; onedrivesharepoint = 'OneDrive and SharePoint'
    sharepointlists = 'SharePoint Lists'; word = 'Word'; copilot = 'Copilot'; me = 'User profile'; knowledge = 'Knowledge'; admin = 'Microsoft 365 admin'
    excel = 'Excel'; planner = 'Planner'; windows365foragents = 'Windows 365 for Agents'; agenttools = 'Agent Tools (shared permission)'
}

# One key for every name a server goes by: "Work IQ Mail MCP", "McpServers.Mail.All", "mcp_MailTools" and "a365outlookmailmcp" are all "mail".
function ConvertTo-McpServerKey {
    param([string]$Name)
    $n = ([string]$Name).ToLowerInvariant().Trim()
    if ($n -match '^mcpservers\.(.+)\.all$') { $n = $Matches[1] }
    $n = $n -replace '\((preview|deprecated)\)', '' -replace '\s*-\s*byo$', ''
    $n = $n -replace '^(mcp_|a365)', ''
    $n = $n -replace '^(work\s*iq|microsoft(\s*365)?|m365)\s*', ''
    $n = $n -replace '[^a-z0-9]', ''
    do { $before = $n; $n = $n -replace '(remoteserver|server|tools|mcp|connector)$', '' } while ($n -and $n -ne $before)
    if ($script:McpAliases.ContainsKey($n)) { $n = $script:McpAliases[$n] }
    if (-not $n) { $n = ([string]$Name).ToLowerInvariant() -replace '[^a-z0-9]', '' }
    $n
}

# The MCP scopes in a grant: shared server scopes and the per-server scope. McpServersMetadata.Read.All only lists servers.
function Get-McpScopes {
    param([string]$Scope)
    @(([string]$Scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $_ -match '^McpServers\.[^.]+\.All$' -or $_ -eq 'Tools.ListInvoke.All' })
}

# Does a blueprint pass one scope of a resource on to its agent identities? Inherit is its inheritablePermissions list.
function Test-McpInherited {
    param([object[]]$Inherit, [string]$ResourceAppId, [string]$Scope)
    Test-InheritPasses -Pattern (Get-InheritPattern -Inherit $Inherit -ResourceAppId $ResourceAppId) -Scope $Scope
}

# What a blueprint passes on for one resource, as { Kind = allAllowed, enumerated or noScopes; Scopes }; Present is false when the
# blueprint has no entry for the resource, which passes nothing.
function Get-InheritPattern {
    param([object[]]$Inherit, [string]$ResourceAppId)
    $e = @($Inherit | Where-Object { $_ -and [string]$_.resourceAppId -eq $ResourceAppId })[0]
    $s = if ($e) { $e.inheritableScopes } else { $null }
    $type = [string]$s.'@odata.type'; $kind = [string]$s.kind
    $k = if ($type -match 'allAllowed' -or $kind -eq 'allAllowed') { 'allAllowed' } elseif ($type -match 'enumerated' -or $kind -like 'enumerated*') { 'enumerated' } else { 'noScopes' }
    [pscustomobject]@{ Kind = $k; Scopes = @(if ($k -eq 'enumerated') { @($s.scopes) | Where-Object { $_ } | ForEach-Object { [string]$_ } }); Present = [bool]$e }
}

function Test-InheritPasses {
    param([object]$Pattern, [string]$Scope)
    $Pattern.Kind -eq 'allAllowed' -or ($Pattern.Kind -eq 'enumerated' -and @($Pattern.Scopes) -contains $Scope)
}

# An inheritance with scopes taken out or put back. Only MCP scopes are taken out or put back. Taking one out of allAllowed lists
# what the blueprint holds for the resource (Held) without it; a list left empty passes nothing.
function Edit-InheritPattern {
    param([object]$Pattern, [string[]]$Remove, [string[]]$Add, [string[]]$Held)
    if ($Add) {
        if ($Pattern.Kind -eq 'allAllowed') { return $Pattern }
        $list = Edit-McpScope -Scope (@($Pattern.Scopes) -join ' ') -Add $Add
    } else {
        $from = if ($Pattern.Kind -eq 'allAllowed') { @($Held) } else { @($Pattern.Scopes) }
        $list = Edit-McpScope -Scope ($from -join ' ') -Remove $Remove
    }
    $scopes = @($list.Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
    [pscustomobject]@{ Kind = $(if ($scopes.Count) { 'enumerated' } else { 'noScopes' }); Scopes = $scopes; Present = $true }
}

# The compact JSON a log keeps for an inheritance, and back. Reading refuses anything the tool would not write.
function ConvertTo-InheritPatternJson {
    param([object]$Pattern)
    $o = [ordered]@{ kind = $Pattern.Kind }
    if ($Pattern.Kind -eq 'enumerated') { $o.scopes = @($Pattern.Scopes) }
    $o | ConvertTo-Json -Compress
}
function ConvertFrom-InheritPatternJson {
    param([string]$Json)
    try { $o = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    $kind = [string]$o.kind
    $scopes = @($o.scopes | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    if ($kind -notin 'allAllowed', 'enumerated', 'noScopes' -or ($kind -eq 'enumerated') -ne [bool]$scopes.Count) { return $null }
    if (@($scopes | Where-Object { $_ -notmatch '^[A-Za-z0-9._-]+$' }).Count) { return $null }
    [pscustomobject]@{ Kind = $kind; Scopes = $scopes; Present = $true }
}

function Test-InheritPatternSame {
    param([object]$A, [object]$B)
    $A.Kind -eq $B.Kind -and ((@($A.Scopes) | Sort-Object) -join ' ') -eq ((@($B.Scopes) | Sort-Object) -join ' ')
}

# The body that sets one resource's inheritance. inheritableRoles is left out, so it keeps its value.
function New-InheritPatternBody {
    param([object]$Pattern)
    $s = switch ($Pattern.Kind) {
        'allAllowed' { [ordered]@{ '@odata.type' = 'microsoft.graph.allAllowedScopes' } }
        'enumerated' { [ordered]@{ '@odata.type' = 'microsoft.graph.enumeratedScopes'; scopes = @($Pattern.Scopes) } }
        default { [ordered]@{ '@odata.type' = 'microsoft.graph.noScopes' } }
    }
    @{ inheritableScopes = $s } | ConvertTo-Json -Depth 4 -Compress
}

# Is a logged change of inheritance one the tool makes? Removing a scope takes it out of allAllowed or a list; putting one back adds it
# to a list. Lists before and after may differ only by MCP scopes.
function Test-InheritChangeShape {
    param([object]$Before, [object]$After, [string]$Scope, [switch]$Removed)
    if (-not $Before -or -not $After) { return $false }
    $passBefore = Test-InheritPasses -Pattern $Before -Scope $Scope
    $passAfter = Test-InheritPasses -Pattern $After -Scope $Scope
    if ($Removed) { if (-not $passBefore -or $passAfter -or $After.Kind -eq 'allAllowed') { return $false } }
    elseif ($passBefore -or -not $passAfter -or $Before.Kind -eq 'allAllowed' -or $After.Kind -ne 'enumerated') { return $false }
    if ($Before.Kind -eq 'allAllowed') { return $true }
    $diff = @(@($Before.Scopes) | Where-Object { @($After.Scopes) -notcontains $_ }) + @(@($After.Scopes) | Where-Object { @($Before.Scopes) -notcontains $_ })
    $diff.Count -gt 0 -and @($diff | Where-Object { -not (Test-OneMcpScope $_) }).Count -eq 0
}

$script:McpDeclaredKql = @'
AgentsInfo
| summarize arg_max(Timestamp, *) by AgentId
| extend r = todynamic(RawAgentInfo)
| extend Servers = array_concat(coalesce(McpServers, dynamic([])), coalesce(r.mcpServers, dynamic([])))
| mv-expand m = Servers
| extend Server = tostring(m.name)
| where isnotempty(Server)
| project CatalogId = tolower(tostring(r.titleId)), Agent = Name, Platform, Server, Endpoint = tostring(coalesce(m.endpoint, m.url))
| distinct CatalogId, Agent, Platform, Server, Endpoint
'@

# Tool calls to MCP servers, as the agent's runtime, the Agent 365 gateway or the MCP server itself reports them. Initialize
# and ListTools are the connection handshake, counted apart from the calls themselves.
$script:McpUsageKql = @'
CloudAppEvents
| where Timestamp > ago(30d) and ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend d = todynamic(RawEventData)
| extend ToolType = tostring(d.ToolType), Server = tostring(d.ToolServerName), Tool = tostring(d.ToolName)
| extend Server = iff(isempty(Server) and Tool startswith "mcp_", extract(@"^(mcp_[A-Za-z0-9]+)", 1, Tool), Server)
| where isnotempty(Server) and (ActionType in ("ExecuteToolByGateway", "ExecuteToolByMCPServer") or ToolType startswith "MCP" or isnotempty(tostring(d.ToolServerName)) or Tool startswith "mcp_")
| extend Op = iff(ToolType has "Initialize" or ToolType has "ListTools", "connect", "call"),
         Via = case(ActionType == "ExecuteToolByGateway", "Agent 365 gateway", ActionType == "ExecuteToolByMCPServer", "MCP server", ToolType has "Power Platform", "Power Platform connector", "Agent SDK"),
         Failed = isnotempty(tostring(d.ErrorMessage)) or isnotempty(tostring(d.ErrorCode))
| summarize Calls = countif(Op == "call"), Calls7 = countif(Op == "call" and Timestamp > ago(7d)), Calls14 = countif(Op == "call" and Timestamp > ago(14d)),
            Connects = countif(Op == "connect"), Errors = countif(Failed), Last = max(Timestamp), LastCall = maxif(Timestamp, Op == "call"),
            Tools = make_set_if(Tool, Op == "call", 12), Via = make_set(Via), AgentName = take_any(tostring(d.AgentName))
    by AgentId = tolower(tostring(d.AgentId)), PlatformAgentId = tolower(tostring(d.PlatformAgentId)), BlueprintId = tolower(tostring(d.AgentBlueprintId)), Server
'@

# The tenant's Conditional Access policies as Graph returns them.
function Get-CaPoliciesRaw {
    Get-GraphAll -Uri $script:CaPolicyBase
}

# Agent identity id (lowercased) -> the ids of its agent user accounts.
function Get-AgentUserIdsByIdentity {
    $map = @{}
    foreach ($u in (Get-AgentUsers)) {
        $p = ([string]$u.identityParentId).ToLowerInvariant()
        if (-not $p) { continue }
        if (-not $map.ContainsKey($p)) { $map[$p] = New-Object 'System.Collections.Generic.List[string]' }
        $map[$p].Add([string]$u.id)
    }
    $byIdentity = @{}
    foreach ($k in $map.Keys) { $byIdentity[$k] = $map[$k].ToArray() }
    $byIdentity
}

# Every delegated grant that carries an MCP scope, with the client and the resource it joins. Grants are read tenant-wide because
# a BYO server can have any name. Scopes holds the MCP scopes; Scope keeps the whole list, which a change must preserve.
function Get-McpGrantData {
    $raw = @(Get-GraphAll -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$select=id,clientId,resourceId,principalId,scope,consentType&$top=999' |
             Where-Object { (Get-McpScopes ([string]$_.scope)).Count })
    $ids = @(@($raw | ForEach-Object { [string]$_.clientId; [string]$_.resourceId }) | Where-Object { $_ } | Get-Distinct)
    $sp = if ($ids.Count) { Invoke-GraphBatch -Version beta -Requests @($ids | ForEach-Object { @{ id = $_; method = 'GET'; url = ('/servicePrincipals/{0}?$select=id,appId,displayName' -f $_) } }) -Activity 'Reading MCP permission holders' } else { @{} }
    $clients = @{}
    foreach ($id in $ids) {
        $b = if ($sp[$id] -and $sp[$id].Status -eq 200) { $sp[$id].Body } else { $null }
        $type = switch -Wildcard ([string]$b.'@odata.type') { '*agentIdentityBlueprintPrincipal' { 'blueprint' } '*agentIdentity' { 'identity' } default { 'app' } }
        $clients[$id.ToLowerInvariant()] = [pscustomobject]@{ Id = $id; Name = $(if ($b) { [string]$b.displayName } else { $id }); AppId = $(if ($b) { [string]$b.appId } else { '' }); Type = $type }
    }
    $grants = @($raw | ForEach-Object {
        $res = $clients[([string]$_.resourceId).ToLowerInvariant()]
        [pscustomobject]@{ Id = [string]$_.id; ClientId = ([string]$_.clientId).ToLowerInvariant(); ResourceId = ([string]$_.resourceId).ToLowerInvariant()
                           ResourceAppId = [string]$res.AppId; ResourceName = [string]$res.Name; PrincipalId = [string]$_.principalId
                           Scopes = @(Get-McpScopes ([string]$_.scope)); Scope = [string]$_.scope; Consent = [string]$_.consentType }
    })
    [pscustomobject]@{ Grants = $grants; Clients = $clients }
}

# The application object id of each blueprint, keyed by its app id (lowercased).
function Get-BlueprintObjectIds {
    param([string[]]$AppIds)
    $map = @{}
    $apps = @($AppIds | Where-Object { $_ -match $script:GuidPattern } | ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct)
    if ($apps.Count -eq 0) { return $map }
    $objs = Invoke-GraphBatch -Requests @($apps | ForEach-Object { @{ id = $_; method = 'GET'; url = ("/applications(appId='{0}')?`$select=id" -f $_) } }) -Activity 'Reading agent blueprints'
    foreach ($a in $apps) { if ($objs[$a] -and $objs[$a].Status -eq 200) { $map[$a] = [string]$objs[$a].Body.id } }
    $map
}

# Blueprint app id (lowercased) -> its inheritablePermissions entries, for the blueprints among the grant holders.
function Get-McpInheritance {
    param([string[]]$BlueprintAppIds)
    $map = @{}
    $objectIds = Get-BlueprintObjectIds $BlueprintAppIds
    if ($objectIds.Count -eq 0) { return $map }
    $res = Invoke-GraphBatch -Version beta -Requests @($objectIds.Keys | ForEach-Object { @{ id = $_; method = 'GET'; url = ('/applications/{0}/microsoft.graph.agentIdentityBlueprint/inheritablePermissions' -f $objectIds[$_]) } }) -Activity 'Reading inheritable permissions'
    foreach ($a in $objectIds.Keys) { $map[$a] = if ($res[$a] -and $res[$a].Status -eq 200) { @(Get-ItemList $res[$a].Body.value) } else { @() } }
    $map
}

# Catalog packages that stand for a whole blueprint (an A365 SDK agent registered as a template) carry no agent identity; their
# manifest id is the blueprint's app id. Returns package id -> { AppId; Principal; Identities }, the blueprint principal being
# what Conditional Access targets to cover every agent identity made from the blueprint.
function Get-McpBlueprintPackages {
    param([object[]]$Packages)
    $map = @{}
    $cands = @($Packages | Where-Object { -not $_.agentIdentityId -and [string]$_.manifestId -match $script:GuidPattern -and @($_.elementTypes) -contains 'AgenticUserTemplates' })
    if ($cands.Count -eq 0) { return $map }
    $apps = @($cands | ForEach-Object { ([string]$_.manifestId).ToLowerInvariant() } | Get-Distinct)
    $principals = Get-ServicePrincipalsByAppId -AppIds $apps -Version beta -Activity 'Reading agent blueprints'
    $made = Get-BlueprintIdentities @($apps | Where-Object { $principals.ContainsKey($_) })
    foreach ($p in $cands) {
        $a = ([string]$p.manifestId).ToLowerInvariant()
        $pr = $principals[$a]
        if (-not $pr) { continue }
        $map[[string]$p.id] = [pscustomobject]@{ AppId = $a; Principal = [string]$pr.id; Identities = @($made[$a] | Where-Object { $_ } | ForEach-Object { $_.Id }) }
    }
    $map
}

# The agent identities made from each blueprint, keyed by the blueprint's app id (lowercased): a { Id (lowercased); Name } for each,
# or $null when Entra could not be read for that blueprint. The agent identity list pages at 100 at most; later pages are followed.
function Get-BlueprintIdentities {
    param([string[]]$AppIds)
    $map = @{}
    $apps = @($AppIds | Where-Object { $_ -match $script:GuidPattern } | ForEach-Object { $_.ToLowerInvariant() } | Get-Distinct)
    if ($apps.Count -eq 0) { return $map }
    $reqs = @($apps | ForEach-Object { @{ id = $_; method = 'GET'; url = ("/servicePrincipals/microsoft.graph.agentIdentity?`$filter=agentIdentityBlueprintId eq '{0}'&`$select=id,displayName&`$top=100" -f $_) } })
    $res = Invoke-GraphBatch -Version beta -Requests $reqs -Activity 'Reading agent blueprints'
    foreach ($a in $apps) {
        $r = $res[$a]
        if (-not $r -or $r.Status -ne 200) { $map[$a] = $null; continue }
        $items = @(Get-ItemList $r.Body.value)
        if ($r.Body.'@odata.nextLink') { $items += @(Get-GraphAll -Uri ([string]$r.Body.'@odata.nextLink')) }
        $map[$a] = @($items | ForEach-Object { [pscustomobject]@{ Id = ([string]$_.id).ToLowerInvariant(); Name = [string]$_.displayName } })
    }
    $map
}

# Server key -> its Entra application { AppId; Name }: the per-server applications agents hold grants to, plus Microsoft's own
# servers that exist in the tenant.
function Get-McpServerApps {
    param([object[]]$Grants)
    $apps = @{}
    foreach ($g in @($Grants)) {
        if ($g.Scopes -contains 'Tools.ListInvoke.All' -and $g.ResourceAppId) { $apps[(ConvertTo-McpServerKey $g.ResourceName)] = [pscustomobject]@{ AppId = $g.ResourceAppId; Name = $g.ResourceName } }
    }
    $missing = @($script:McpServerApps.Keys | Where-Object { -not $apps.ContainsKey($_) })
    if ($missing.Count) {
        $list = ($missing | ForEach-Object { "'{0}'" -f $script:McpServerApps[$_] }) -join ','
        try {
            foreach ($s in @((Invoke-Graph -Uri ("https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId in ({0})&`$select=appId,displayName" -f $list)).value)) {
                $k = @($missing | Where-Object { $script:McpServerApps[$_] -eq [string]$s.appId })[0]
                if ($k) { $apps[$k] = [pscustomobject]@{ AppId = [string]$s.appId; Name = [string]$s.displayName } }
            }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $apps['agenttools'] = [pscustomobject]@{ AppId = $script:AgentToolsAppId; Name = 'Agent Tools' }
    $apps
}

# Why a row cannot be blocked, or an empty string when it can.
function Get-McpBlockReason {
    param([object]$Row)
    if ($Row.Kind -eq 'App, not an agent') { return 'An application, not an agent. Its access is an ordinary app permission: review or remove it in Entra (Enterprise applications > Permissions).' }
    if ($Row.Kind -ne 'Agent') { return 'Not an agent in the catalog, so there is no agent identity to block. Block its identities in Entra Conditional Access directly.' }
    if (-not $Row.Granted -and ($Row.Via -like '*Power Platform connector*' -or $Row.Platform -eq 'Copilot Studio')) { return 'It reaches this server through a Power Platform connector (Copilot Studio), which Conditional Access for agents does not cover. Use a Power Platform data policy, or remove the tool from the agent.' }
    if (-not $Row.IdentityId) { return 'The agent has no Entra agent identity, so Conditional Access for agents cannot apply to it.' }
    if ($Row.ServerKey -ne 'agenttools' -and $Row.Shared -and -not $Row.OwnApp) { return 'It reaches this server only through the shared permission. Block the "Agent Tools (shared permission)" row of this agent instead, which blocks every server that permission covers.' }
    if (-not $Row.ResourceAppId) { return 'No Entra application is known for this server in your tenant, so Conditional Access has nothing to target.' }
    ''
}

# Whether Conditional Access blocks one agent from one MCP server, for its identity and for its agent user accounts, enforced or
# report-only. Only policies that name the server's application count: a policy for all resources is not an MCP block, and one
# with an agent risk condition blocks only at that risk.
function Get-McpBlockState {
    param([object[]]$Policies, [string]$AppId, [string[]]$IdentityKeys, [string[]]$AgentUserIds)
    $rank = @{ '' = 0; 'Report-only' = 1; 'On' = 2 }
    $ik = @($IdentityKeys | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $uk = @($AgentUserIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $app = ([string]$AppId).ToLowerInvariant()
    $idState = ''; $userHits = @{}; $names = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in @($Policies)) {
        if (-not $app) { break }
        $state = switch ([string]$p.state) { 'enabled' { 'On' } 'enabledForReportingButNotEnforced' { 'Report-only' } default { '' } }
        if (-not $state -or @($p.grantControls.builtInControls) -notcontains 'block') { continue }
        $c = $p.conditions
        if (@($c.agentIdRiskLevels | Where-Object { $_ }).Count) { continue }
        $apps = @($c.applications.includeApplications | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($apps -notcontains $app -or @($c.applications.excludeApplications | ForEach-Object { ([string]$_).ToLowerInvariant() }) -contains $app) { continue }
        $hit = $false
        $inc = @($c.clientApplications.includeAgentIdServicePrincipals | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $exc = @(@($c.clientApplications.excludeAgentIdServicePrincipals) + @($c.clientApplications.excludeServicePrincipals) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        if ($ik.Count -and ($inc -contains 'all' -or @($inc | Where-Object { $ik -contains $_ }).Count) -and -not @($exc | Where-Object { $ik -contains $_ }).Count) {
            if ($rank[$state] -gt $rank[$idState]) { $idState = $state }
            $hit = $true
        }
        $users = @($c.users.includeUsers | ForEach-Object { ([string]$_).ToLowerInvariant() })
        # Agent user accounts are targeted under conditions.agents. A policy that only names one under Users does not apply to it.
        $agentUsers = @($c.agents.includeAgentUsers | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $userExc = @(@($c.users.excludeUsers) + @($c.agents.excludeAgentUsers) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        foreach ($u in $uk) {
            if (($users -contains 'allagentidusers' -or $agentUsers -contains 'all' -or $agentUsers -contains $u) -and $userExc -notcontains $u) {
                if (-not $userHits.ContainsKey($u) -or $rank[$state] -gt $rank[$userHits[$u]]) { $userHits[$u] = $state }
                $hit = $true
            }
        }
        if ($hit) { $names.Add(('{0} ({1})' -f $p.displayName, $(if ($state -eq 'On') { 'on' } else { 'report-only' }))) }
    }
    $userState = 'n/a'
    if ($uk.Count) {
        $min = (@($uk | ForEach-Object { if ($userHits.ContainsKey($_)) { $rank[$userHits[$_]] } else { 0 } }) | Measure-Object -Minimum).Minimum
        $userState = @('', 'Report-only', 'On')[[int]$min]
    }
    $parts = @($idState) + @(if ($userState -ne 'n/a') { $userState })
    $kind = if (@($parts | Where-Object { $_ -ne 'On' }).Count -eq 0) { 'Blocked' }
            elseif (@($parts | Where-Object { $_ -eq 'On' }).Count) { 'Partly blocked' }
            elseif (@($parts | Where-Object { $_ -eq 'Report-only' }).Count) { 'Report-only' }
            else { '' }
    $word = { param($s) switch ($s) { 'On' { 'blocked' } 'Report-only' { 'report-only' } default { 'not blocked' } } }
    $text = if ($kind) {
        'Agent identity: {0}. {1}' -f (& $word $idState), $(if ($userState -eq 'n/a') { 'It has no agent user account.' } else { 'Agent user account{0}: {1}.' -f $(if ($uk.Count -gt 1) { 's' } else { '' }), (& $word $userState) })
    } else { '' }
    [pscustomobject]@{ Kind = $kind; Identity = $idState; Users = $userState; Policies = $names.ToArray(); Text = $text }
}

function Set-McpBlockState {
    param([object]$Row, [object[]]$Policies)
    $s = Get-McpBlockState -Policies $Policies -AppId $Row.ResourceAppId -IdentityKeys $Row.CaKeys -AgentUserIds $Row.AgentUserIds
    $Row.Block = $s.Kind; $Row.BlockText = $s.Text; $Row.BlockPolicies = ($s.Policies -join '; ')
}

# A row for one agent and one server, with nothing known yet.
function New-McpAccessRow {
    param([object]$AgentInfo, [string]$ServerKey)
    [pscustomobject]@{
        Agent = $AgentInfo.Agent; AgentId = $AgentInfo.AgentId; Kind = $AgentInfo.Kind; Platform = $AgentInfo.Platform; IdentityId = $AgentInfo.IdentityId; IdentityKind = $AgentInfo.IdentityKind
        CaKeys = @($AgentInfo.CaKeys); AgentUserIds = @($AgentInfo.AgentUserIds)
        Server = ''; ServerKey = $ServerKey; Names = (New-Object 'System.Collections.Generic.List[string]'); ResourceAppId = ''; ResourceName = ''
        Granted = $false; OwnApp = $false; Shared = $false; SharedScope = $false; NotInherited = $false; PermParts = (New-Object 'System.Collections.Generic.List[string]'); Permission = 'None found'; Covers = ''
        Declared = $false; DeclaredAs = ''
        Calls = 0; Calls7 = 0; Calls14 = 0; Calls30 = 0; Connects = 0; Errors = 0; LastSeen = $null; LastCall = $null; Tools = ''; Via = ''
        Block = ''; BlockText = ''; BlockPolicies = ''; CanBlock = ''; Note = ''
    }
}

# Join permissions, set-up servers and tool calls into one row per agent and server. Inputs are already read: Grants and Clients
# from Get-McpGrantData, Inherit from Get-McpInheritance, IdentityIds from Get-AgentIdentityIds, AgentUsers from
# Get-AgentUserIdsByIdentity, Declared and Usage from the hunting queries, KeyMap from Get-AgentKeyMap, ServerApps from
# Get-McpServerApps. Packages are the catalog agents in scope; IncludeOthers adds blueprints and apps that are not one of them.
function New-McpAccessRows {
    param([object[]]$Packages, [hashtable]$IdentityIds, [hashtable]$AgentUsers, [object[]]$Grants, [hashtable]$Clients, [hashtable]$Inherit,
          [object[]]$Declared, [object[]]$Usage, [hashtable]$KeyMap, [hashtable]$ServerApps, [hashtable]$Blueprints, [switch]$IncludeOthers)
    $agents = @{}; $rows = [ordered]@{}
    $byIdentity = @{}; $byPrincipal = @{}; $byCatalog = @{}; $byBlueprint = @{}
    $usersOf = { param([string[]]$Ids) @($Ids | Where-Object { $_ } | ForEach-Object { $i = $_.ToLowerInvariant(); if ($AgentUsers -and $AgentUsers.ContainsKey($i)) { $AgentUsers[$i] } }) }
    $addPrincipal = { param([string]$Principal, [string]$Key) $pr = $Principal.ToLowerInvariant(); if (-not $byPrincipal.ContainsKey($pr)) { $byPrincipal[$pr] = @() }; $byPrincipal[$pr] += $Key }
    foreach ($p in @($Packages)) {
        $key = ([string]$p.id).ToLowerInvariant()
        $iid = ([string]$p.agentIdentityId).ToLowerInvariant()
        $ids = if ($iid -and $IdentityIds) { $IdentityIds[[string]$p.agentIdentityId] } else { $null }
        $bp = if (-not $iid -and $Blueprints) { $Blueprints[[string]$p.id] } else { $null }
        $agents[$key] = if ($bp) {
            [pscustomobject]@{ Agent = [string]$p.displayName; AgentId = [string]$p.id; Kind = 'Agent'; Platform = 'A365 SDK blueprint'; IdentityId = $bp.Principal; IdentityKind = 'Blueprint'
                               CaKeys = @($bp.Principal); AgentUserIds = @(& $usersOf $bp.Identities); BlueprintAppId = $bp.AppId }
        } else {
            [pscustomobject]@{ Agent = [string]$p.displayName; AgentId = [string]$p.id; Kind = 'Agent'; Platform = (Get-PlatformLabel -Package $p); IdentityId = [string]$p.agentIdentityId; IdentityKind = 'Agent identity'
                               CaKeys = @([string]$p.agentIdentityId, $(if ($ids) { [string]$ids.Principal }) | Where-Object { $_ })
                               AgentUserIds = @(& $usersOf @($iid)); BlueprintAppId = $(if ($ids) { ([string]$ids.Blueprint).ToLowerInvariant() } else { '' }) }
        }
        $byCatalog[$key] = $key
        if ($iid) { $byIdentity[$iid] = $key }
        if ($ids -and $ids.Principal) { & $addPrincipal $ids.Principal $key }
        if ($bp) { & $addPrincipal $bp.Principal $key; $byBlueprint[$bp.AppId] = $key }
    }
    # An agent identity with no package of its own is counted under its blueprint's package.
    foreach ($p in @($Packages)) {
        $bp = if ($Blueprints) { $Blueprints[[string]$p.id] } else { $null }
        if ($bp) { foreach ($i in $bp.Identities) { $i = $i.ToLowerInvariant(); if (-not $byIdentity.ContainsKey($i)) { $byIdentity[$i] = ([string]$p.id).ToLowerInvariant() } } }
    }
    $other = {
        param([string]$Key, [string]$Name, [string]$Kind)
        if (-not $agents.ContainsKey($Key)) { $agents[$Key] = [pscustomobject]@{ Agent = $Name; AgentId = ''; Kind = $Kind; Platform = ''; IdentityId = ''; IdentityKind = ''; CaKeys = @(); AgentUserIds = @(); BlueprintAppId = '' } }
        $Key
    }
    $rowFor = {
        param([string]$AgentKey, [string]$ServerKey, [string]$Name)
        $k = "$AgentKey|$ServerKey"
        if (-not $rows.Contains($k)) { $rows[$k] = New-McpAccessRow -AgentInfo $agents[$AgentKey] -ServerKey $ServerKey }
        if ($Name -and -not $rows[$k].Names.Contains($Name)) { $rows[$k].Names.Add($Name) }
        $rows[$k]
    }

    # Permissions: a grant to the agent identity itself, or to its blueprint (which counts only when the blueprint passes it on).
    foreach ($g in @($Grants)) {
        $c = $Clients[$g.ClientId]
        $type = if ($c) { $c.Type } else { 'app' }
        $targets = @(switch ($type) {
            'identity'  { if ($byIdentity.ContainsKey($g.ClientId)) { $byIdentity[$g.ClientId] } }
            'blueprint' { if ($byPrincipal.ContainsKey($g.ClientId)) { $byPrincipal[$g.ClientId] } }
        })
        if ($targets.Count -eq 0) {
            if (-not $IncludeOthers) { continue }
            $kind = switch ($type) { 'blueprint' { 'Blueprint, not in the catalog' } 'identity' { 'Agent identity, not in the catalog' } default { 'App, not an agent' } }
            $targets = @(& $other "client:$($g.ClientId)" $(if ($c) { $c.Name } else { $g.ClientId }) $kind)
        }
        foreach ($t in $targets) {
            $a = $agents[$t]
            foreach ($s in $g.Scopes) {
                $own = $s -eq 'Tools.ListInvoke.All'
                $sk = if ($own) { ConvertTo-McpServerKey $g.ResourceName } else { ConvertTo-McpServerKey $s }
                $passed = $type -ne 'blueprint' -or -not $a.BlueprintAppId -or (Test-McpInherited -Inherit $(if ($Inherit) { $Inherit[$a.BlueprintAppId] }) -ResourceAppId $g.ResourceAppId -Scope $s)
                if ($type -eq 'blueprint' -and $a.Kind -ne 'Agent') { $passed = $true }
                $holder = switch ($type) { 'identity' { 'Agent identity' } 'blueprint' { 'Blueprint' } default { 'Application' } }
                $line = '{0}: {1} on {2}{3}{4}' -f $holder, $s, $g.ResourceName, $(if ($g.Consent -eq 'Principal') { ', for one user' } else { '' }),
                        $(if (-not $passed) { ' (not inherited, so the agent does not get it)' } elseif ($type -eq 'blueprint' -and $a.Kind -eq 'Agent') { ' (inherited)' } else { '' })
                $r = & $rowFor $t $sk $(if ($own) { $g.ResourceName } else { '' })
                $r.PermParts.Add($line)
                if ($passed) { $r.Granted = $true; if ($own) { $r.OwnApp = $true } else { $r.Shared = $true } } else { $r.NotInherited = $true }
                if (-not $own) {
                    $r.SharedScope = $true
                    $sr = & $rowFor $t 'agenttools' ''
                    $sr.PermParts.Add($line)
                    if ($passed) { $sr.Granted = $true; $sr.Shared = $true } else { $sr.NotInherited = $true }
                }
            }
        }
    }

    # Servers the agents set up, from Defender's inventory.
    foreach ($d in @($Declared)) {
        $cid = ([string]$d.CatalogId).ToLowerInvariant()
        $t = if ($cid -and $agents.ContainsKey($cid)) { $cid } elseif ($IncludeOthers -and $d.Agent) { & $other "name:$($d.Agent)" ([string]$d.Agent) 'Not in the catalog' } else { $null }
        if (-not $t) { continue }
        $sk = ConvertTo-McpServerKey $d.Server
        if (-not $script:McpLabels.ContainsKey($sk) -and [string]$d.Endpoint -match '/servers/(mcp_[A-Za-z0-9]+)') { $sk = ConvertTo-McpServerKey $Matches[1] }
        $r = & $rowFor $t $sk ([string]$d.Server)
        $r.Declared = $true
        $r.DeclaredAs = (@(@($r.DeclaredAs) + ('{0}{1}' -f $d.Server, $(if ($d.Endpoint) { " ($($d.Endpoint))" } else { '' }))) | Where-Object { $_ } | Get-Distinct) -join '; '
    }

    # Tool calls, tied to an agent through the ids the event carries.
    foreach ($u in @($Usage)) {
        $t = $null
        foreach ($k in @($u.AgentId, $u.PlatformAgentId)) {
            $k = ([string]$k).ToLowerInvariant()
            if (-not $k) { continue }
            if ($byIdentity.ContainsKey($k)) { $t = $byIdentity[$k]; break }
            if ($byCatalog.ContainsKey($k)) { $t = $k; break }
            $cid = if ($KeyMap) { Get-KeyAgent $KeyMap $k } else { '' }
            if ($cid -and $agents.ContainsKey($cid)) { $t = $cid; break }
        }
        $bpk = ([string]$u.BlueprintId).ToLowerInvariant()
        if (-not $t -and $bpk -and $byBlueprint.ContainsKey($bpk)) { $t = $byBlueprint[$bpk] }
        if (-not $t -and $bpk -and $KeyMap) { $cid = Get-KeyAgent $KeyMap $bpk; if ($cid -and $agents.ContainsKey($cid)) { $t = $cid } }
        if (-not $t) {
            if (-not $IncludeOthers) { continue }
            $label = if ($u.AgentName) { [string]$u.AgentName } else { [string]$u.AgentId }
            if (-not $label) { continue }
            $t = & $other "name:$label" $label 'Not in the catalog'
        }
        $r = & $rowFor $t (ConvertTo-McpServerKey $u.Server) ([string]$u.Server)
        $r.Calls30 += [int]$u.Calls; $r.Calls7 += [int]$u.Calls7; $r.Calls14 += [int]$u.Calls14; $r.Connects += [int]$u.Connects; $r.Errors += [int]$u.Errors
        foreach ($pair in @(@('LastSeen', $u.Last), @('LastCall', $u.LastCall))) {
            $when = ConvertTo-EndpointTime $pair[1]
            if ($when -and (-not $r.($pair[0]) -or $when -gt $r.($pair[0]))) { $r.($pair[0]) = $when }
        }
        $r.Tools = (@(@($r.Tools -split '; ') + @($u.Tools | ForEach-Object { [string]$_ }) | Where-Object { $_ } | Get-Distinct) -join '; ')
        $r.Via = (@(@($r.Via -split '; ') + @($u.Via | ForEach-Object { [string]$_ }) | Where-Object { $_ } | Get-Distinct) -join '; ')
    }

    # Finish each row: names, the application a block would target, what the shared row covers, and the permission in short.
    foreach ($r in $rows.Values) {
        $app = if ($ServerApps) { $ServerApps[$r.ServerKey] } else { $null }
        if ($app) { $r.ResourceAppId = $app.AppId; $r.ResourceName = $app.Name }
        $r.Server = if ($r.ServerKey -eq 'agenttools') { $script:McpLabels['agenttools'] } elseif ($app) { $app.Name } elseif ($script:McpLabels.ContainsKey($r.ServerKey)) { $script:McpLabels[$r.ServerKey] } elseif ($r.Names.Count) { $r.Names[0] } else { $r.ServerKey }
        $r.Permission = if ($r.OwnApp -and $r.Shared) { 'Own and shared' } elseif ($r.OwnApp) { 'Own' } elseif ($r.Shared) { 'Shared' } elseif ($r.NotInherited) { 'Blueprint only' } else { 'None found' }
    }
    $sharedByAgent = @{}
    foreach ($r in @($rows.Values | Where-Object { $_.ServerKey -ne 'agenttools' -and $_.SharedScope })) {
        $k = '{0}|{1}' -f $r.Agent, $r.AgentId
        if (-not $sharedByAgent.ContainsKey($k)) { $sharedByAgent[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $sharedByAgent[$k].Add($r)
    }
    foreach ($r in @($rows.Values | Where-Object { $_.ServerKey -eq 'agenttools' })) {
        $mine = @($sharedByAgent[('{0}|{1}' -f $r.Agent, $r.AgentId)] | Where-Object { $_ })
        $r.Covers = (@($mine | ForEach-Object { $_.Server }) | Get-Distinct) -join ', '
        $r.Tools = $r.Covers
        foreach ($m in $mine) {
            $r.Calls30 += $m.Calls30; $r.Calls7 += $m.Calls7; $r.Calls14 += $m.Calls14; $r.Connects += $m.Connects; $r.Errors += $m.Errors
            if ($m.LastSeen -and (-not $r.LastSeen -or $m.LastSeen -gt $r.LastSeen)) { $r.LastSeen = $m.LastSeen }
            if ($m.LastCall -and (-not $r.LastCall -or $m.LastCall -gt $r.LastCall)) { $r.LastCall = $m.LastCall }
            $r.Via = (@(@($r.Via -split '; ') + @($m.Via -split '; ')) | Where-Object { $_ } | Get-Distinct) -join '; '
        }
    }
    foreach ($r in $rows.Values) { $r.Calls = $r.Calls30; $r.CanBlock = Get-McpBlockReason $r }
    [pscustomobject]@{ Rows = @($rows.Values); Agents = $agents }
}

# Read everything the MCP view needs and build its rows. OnlyIds limits the agents (catalog ids); without it, blueprints and apps
# that are not catalog agents but hold MCP permissions are listed too.
function Get-McpAccessReport {
    param([object[]]$Packages, [string[]]$OnlyIds, [scriptblock]$OnStatus)
    $say = { param($m) if ($OnStatus) { & $OnStatus $m } }
    $only = @($OnlyIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $scope = @(if ($only.Count) { $Packages | Where-Object { $only -contains ([string]$_.id).ToLowerInvariant() } } else { $Packages })
    & $say 'Reading MCP permissions in Entra...'
    $g = Get-McpGrantData
    $serverApps = Get-McpServerApps -Grants $g.Grants
    & $say 'Reading agent identities, blueprints and agent user accounts...'
    $ids = Get-AgentIdentityIds @($scope | ForEach-Object { $_.agentIdentityId })
    $blueprints = Get-McpBlueprintPackages -Packages $scope
    $inherit = Get-McpInheritance @(@($ids.Values | ForEach-Object { $_.Blueprint }) + @($blueprints.Values | ForEach-Object { $_.AppId }))
    $users = Get-AgentUserIdsByIdentity
    & $say 'Reading the MCP servers agents set up and the tool calls they made (Defender)...'
    $keyMap = Get-AgentKeyMap
    $declared = @(Invoke-HuntingQuery -Query $script:McpDeclaredKql -Hint 'Check ThreatHunting.Read.All consent and that Security for AI is onboarded.')
    $usage = @(Invoke-HuntingQuery -Query $script:McpUsageKql -Hint 'Check ThreatHunting.Read.All consent and that the Agent 365 audit feed reaches Defender.' | ForEach-Object {
        [pscustomobject]@{ AgentId = [string]$_.AgentId; PlatformAgentId = [string]$_.PlatformAgentId; BlueprintId = [string]$_.BlueprintId; AgentName = [string]$_.AgentName; Server = [string]$_.Server
                           Calls = [int]$_.Calls; Calls7 = [int]$_.Calls7; Calls14 = [int]$_.Calls14; Connects = [int]$_.Connects; Errors = [int]$_.Errors
                           Last = $_.Last; LastCall = $_.LastCall; Tools = @(ConvertTo-ObjectList $_.Tools); Via = @(ConvertTo-ObjectList $_.Via) } })
    & $say 'Reading Conditional Access policies...'
    $policies = @(Get-CaPoliciesRaw)
    $built = New-McpAccessRows -Packages $scope -IdentityIds $ids -AgentUsers $users -Grants $g.Grants -Clients $g.Clients -Inherit $inherit `
        -Declared $declared -Usage $usage -KeyMap $keyMap -ServerApps $serverApps -Blueprints $blueprints -IncludeOthers:($only.Count -eq 0)
    foreach ($r in $built.Rows) { Set-McpBlockState -Row $r -Policies $policies }
    [pscustomobject]@{ Rows = $built.Rows; Agents = $built.Agents; ServerApps = $serverApps; Policies = $policies
                       Grants = $g.Grants; Clients = $g.Clients; Inherit = $inherit; IdentityIds = $ids; AgentUsers = $users }
}

# Why a row matters, in a few words, for the chosen period.
function Get-McpRowNote {
    param([object]$Row, [int]$Days, [bool]$Used)
    $n = @()
    if ($Row.Granted -and -not $Used) { $n += "Has the permission but no call in $Days days" }
    if ($Used -and $Row.Calls -eq 0) { $n += 'Connected but called no tool' }
    if ($Used -and -not $Row.Granted) { $n += $(if ($Row.Via -like '*Power Platform connector*') { 'Reached through a Power Platform connector' } else { 'Called, but Entra shows no permission for it' }) }
    if ($Row.Declared -and -not $Row.Granted -and -not $Used) { $n += 'Set up, but no permission and no call found' }
    if ($Row.NotInherited -and -not $Row.Granted) { $n += 'The blueprint holds it but does not pass it to the agent' }
    if ($Row.ServerKey -eq 'agenttools') { $n += 'One permission for every server it covers' }
    $n -join '. '
}

# The rows of one period, filtered: All, Unused (a permission with no call), Used, or Blocked (including report-only). Sets each
# row's Calls and Note for the period.
function Select-McpAccessRows {
    param([object[]]$Rows, [ValidateSet(7, 14, 30)][int]$Days = 30, [ValidateSet('All', 'Unused', 'Used', 'Blocked')][string]$Show = 'All', [string]$Text)
    $since = (Get-Date).AddDays(-$Days)
    $picked = foreach ($r in @($Rows)) {
        $r.Calls = if ($Days -eq 7) { $r.Calls7 } elseif ($Days -eq 14) { $r.Calls14 } else { $r.Calls30 }
        $used = [bool]($r.LastSeen -and $r.LastSeen -ge $since)
        $r.Note = Get-McpRowNote -Row $r -Days $Days -Used $used
        if ($Show -eq 'Unused' -and (-not $r.Granted -or $used)) { continue }
        if ($Show -eq 'Used' -and -not $used) { continue }
        if ($Show -eq 'Blocked' -and -not $r.Block) { continue }
        if ($Text -and ("$($r.Agent) $($r.Server) $($r.Tools) $($r.Permission) $($r.Block)").IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $r
    }
    @($picked | Sort-Object Agent, @{ e = { $_.ServerKey -eq 'agenttools' } }, Server)
}

# Counts for one period's rows (already passed through Select-McpAccessRows for that period).
function Get-McpAccessSummary {
    param([object[]]$Rows, [int]$Days = 30)
    $since = (Get-Date).AddDays(-$Days)
    $servers = @($Rows | Where-Object { $_.ServerKey -ne 'agenttools' })
    $agentRows = @($servers | Where-Object { $_.Kind -eq 'Agent' })
    $used = @($servers | Where-Object { $_.LastSeen -and $_.LastSeen -ge $since })
    [pscustomobject]@{
        Servers = @($servers | ForEach-Object { $_.ServerKey } | Get-Distinct).Count
        Agents = @($agentRows | ForEach-Object { $_.AgentId } | Get-Distinct).Count
        Granted = @($servers | Where-Object { $_.Granted }).Count
        GrantedUsed = @($used | Where-Object { $_.Granted }).Count
        Unused = @($servers | Where-Object { $_.Granted -and -not ($_.LastSeen -and $_.LastSeen -ge $since) }).Count
        Used = $used.Count
        Calls = [int](@($servers | ForEach-Object { $_.Calls }) | Measure-Object -Sum).Sum
        Blocked = @($Rows | Where-Object { $_.Block -in 'Blocked', 'Partly blocked' }).Count
        ReportOnly = @($Rows | Where-Object { $_.Block -eq 'Report-only' }).Count
        Others = @($Rows | Where-Object { $_.Kind -ne 'Agent' } | ForEach-Object { $_.Agent } | Get-Distinct).Count
        Connectors = @($used | Where-Object { -not $_.Granted -and $_.Via -like '*Power Platform connector*' } | ForEach-Object { $_.Agent } | Get-Distinct).Count
    }
}

# One line per server: how many agents hold it, how many called it, the calls, and how many are blocked.
function Get-McpAccessByServer {
    param([object[]]$Rows, [int]$Days = 30)
    $since = (Get-Date).AddDays(-$Days)
    @($Rows | Where-Object { $_.ServerKey -ne 'agenttools' } | Group-Object ServerKey | ForEach-Object {
        $g = @($_.Group)
        [pscustomobject]@{
            Server = $g[0].Server; WithPermission = @($g | Where-Object { $_.Granted }).Count; SetUp = @($g | Where-Object { $_.Declared }).Count
            Called = @($g | Where-Object { $_.LastSeen -and $_.LastSeen -ge $since }).Count; Calls = [int](@($g | ForEach-Object { $_.Calls }) | Measure-Object -Sum).Sum
            Blocked = @($g | Where-Object { $_.Block }).Count
        }
    } | Sort-Object @{ e = { -$_.WithPermission } }, @{ e = { -$_.Called } }, Server)
}

function Get-McpAccessDetailRows {
    param([object]$Row)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $add = { param([string]$Section, [string]$Item, [string]$Info) if ($Info) { $out.Add([pscustomobject]@{ Section = $Section; Item = $Item; Info = $Info }) } }
    & $add 'Agent' 'Agent' $Row.Agent
    & $add 'Agent' 'Kind' $(if ($Row.Kind -eq 'Agent') { "Catalog agent ($($Row.Platform))" } else { $Row.Kind })
    & $add 'Agent' $(if ($Row.IdentityKind -eq 'Blueprint') { 'Blueprint principal' } else { 'Agent identity' }) $(if ($Row.IdentityKind -eq 'Blueprint') { "$($Row.IdentityId) (a block on it covers every agent identity made from the blueprint)" } else { $Row.IdentityId })
    & $add 'Agent' 'Agent user accounts' $(if (@($Row.AgentUserIds).Count) { @($Row.AgentUserIds) -join ', ' } elseif ($Row.IdentityId) { 'None' } else { '' })
    & $add 'Server' 'MCP server' $Row.Server
    & $add 'Server' 'Entra application' $(if ($Row.ResourceAppId) { '{0} ({1})' -f $Row.ResourceName, $Row.ResourceAppId } else { 'Not known in this tenant' })
    & $add 'Server' 'Covers' $Row.Covers
    & $add 'Server' 'Names seen' ((@($Row.Names) | Get-Distinct) -join '; ')
    if ($Row.PermParts.Count) { foreach ($p in $Row.PermParts) { & $add 'Permission' 'Entra' $p } }
    else { & $add 'Permission' 'Entra' 'No delegated permission for this server was found for the agent, its identity or its blueprint.' }
    & $add 'Set up' 'Defender inventory' $(if ($Row.Declared) { $Row.DeclaredAs } else { 'Not listed among the agent''s MCP servers' })
    & $add 'Calls' 'Tool calls' ('{0} in 7 days, {1} in 14 days, {2} in 30 days{3}' -f $Row.Calls7, $Row.Calls14, $Row.Calls30, $(if ($Row.Connects) { "; $($Row.Connects) connection handshake(s)" } else { '' }))
    & $add 'Calls' 'Errors' $(if ($Row.Errors) { [string]$Row.Errors } else { '' })
    & $add 'Calls' 'Last call' $(if ($Row.LastCall) { Format-When $Row.LastCall } elseif ($Row.LastSeen) { 'No tool call; last connection ' + (Format-When $Row.LastSeen) } else { 'None in 30 days' })
    & $add 'Calls' $(if ($Row.ServerKey -eq 'agenttools') { 'Servers' } else { 'Tools called' }) $Row.Tools
    & $add 'Calls' 'Through' $Row.Via
    & $add 'Block' 'Conditional Access' $(if ($Row.Block) { "$($Row.Block). $($Row.BlockText)" } else { 'Not blocked by a policy that names this server.' })
    & $add 'Block' 'Policies' $Row.BlockPolicies
    & $add 'Block' 'Can this tool block it' $(if ($Row.CanBlock) { "No. $($Row.CanBlock)" } else { 'Yes: a Conditional Access policy for this agent and this server only.' })
    $out.ToArray()
}

# A block item for one row. Target is On or Report-only to block in that mode, or empty to remove the block.
function ConvertTo-McpBlockItem {
    param([object]$Row, [string]$Target)
    [pscustomobject]@{ Agent = $Row.Agent; AgentId = $Row.AgentId; IdentityId = $Row.IdentityId; AgentUserIds = @($Row.AgentUserIds | Where-Object { $_ })
                       Server = $Row.Server; ResourceAppId = $Row.ResourceAppId; ResourceName = $Row.ResourceName; Target = $Target }
}

# The server key for a name given on the command line or in the console. "Agent Tools" or "shared" is the shared permission.
function ConvertTo-McpRequestKey {
    param([string]$Name)
    if ($Name -match '^(?i)(agent\s*tools|shared)') { 'agenttools' } else { ConvertTo-McpServerKey $Name }
}

# The rows for chosen agents and server names, so a block can be set up before an agent ever uses the server. A pair the report
# has no row for gets one from what is known about the agent and the server.
function Resolve-McpBlockRows {
    param([object]$Report, [object[]]$Packages, [string[]]$Servers)
    foreach ($p in @($Packages)) {
        foreach ($name in @($Servers | Where-Object { $_ })) {
            $key = ConvertTo-McpRequestKey $name
            $row = @($Report.Rows | Where-Object { $_.AgentId -eq $p.id -and $_.ServerKey -eq $key })[0]
            if (-not $row) {
                $info = $Report.Agents[([string]$p.id).ToLowerInvariant()]
                if (-not $info) { continue }
                $row = New-McpAccessRow -AgentInfo $info -ServerKey $key
                $app = $Report.ServerApps[$key]
                if ($app) { $row.ResourceAppId = $app.AppId; $row.ResourceName = $app.Name; $row.Server = if ($key -eq 'agenttools') { $script:McpLabels['agenttools'] } else { $app.Name } }
                else { $row.Server = $name }
                $row.CanBlock = Get-McpBlockReason $row
                if (-not $app -and -not $row.CanBlock) { $row.CanBlock = "No MCP server called '$name' is known in this tenant." }
                Set-McpBlockState -Row $row -Policies $Report.Policies
            }
            $row
        }
    }
}

# The ids a block policy of this tool holds for its kind of subject.
function Get-McpBlockSubjectIds {
    param([object]$Policy, [ValidateSet('Identities', 'Users')][string]$Subject)
    if ($Subject -eq 'Identities') { @($Policy.conditions.clientApplications.includeAgentIdServicePrincipals | Where-Object { $_ -and $_ -ne 'All' } | ForEach-Object { [string]$_ }) }
    else { @(@($Policy.conditions.agents.includeAgentUsers) + @($Policy.conditions.users.includeUsers) | Where-Object { $_ -and $_ -notin 'None', 'All', 'AllAgentIdUsers' } | ForEach-Object { [string]$_ }) }
}

# The policy this tool keeps for one server, one kind of subject and one mode, or $null.
function Find-McpBlockPolicy {
    param([object[]]$Policies, [string]$AppId, [ValidateSet('Identities', 'Users')][string]$Subject, [ValidateSet('On', 'Report-only')][string]$Mode)
    $state = if ($Mode -eq 'On') { 'enabled' } else { 'enabledForReportingButNotEnforced' }
    foreach ($p in @($Policies)) {
        if (-not ([string]$p.displayName).StartsWith($script:McpBlockPrefix) -or [string]$p.state -ne $state) { continue }
        $apps = @($p.conditions.applications.includeApplications)
        if ($apps.Count -ne 1 -or [string]$apps[0] -ne $AppId) { continue }
        $forIdentities = @($p.conditions.clientApplications.includeAgentIdServicePrincipals | Where-Object { $_ }).Count -gt 0
        if ($forIdentities -eq ($Subject -eq 'Identities')) { return $p }
    }
    $null
}

function New-McpBlockPolicyBody {
    param([string]$AppId, [string]$ResourceName, [ValidateSet('Identities', 'Users')][string]$Subject, [string[]]$Ids, [ValidateSet('On', 'Report-only')][string]$Mode, [switch]$ConditionsOnly, [object]$Existing)
    $conditions = if ($Subject -eq 'Identities') {
        @{ users = @{ includeUsers = @('None') }; clientApplications = @{ includeAgentIdServicePrincipals = @($Ids) }; applications = @{ includeApplications = @($AppId) } }
    } else { @{ users = @{ includeUsers = @('None') }; agents = @{ includeAgentUsers = @($Ids) }; applications = @{ includeApplications = @($AppId) } } }
    # Exclusions an administrator added to an existing policy are sent back unchanged, so an update cannot drop them.
    if ($Existing) {
        foreach ($pair in @('users', 'excludeUsers'), @('users', 'excludeGroups'), @('users', 'excludeRoles'), @('clientApplications', 'excludeAgentIdServicePrincipals'), @('agents', 'excludeAgentUsers'), @('applications', 'excludeApplications')) {
            $kept = @($Existing.conditions.($pair[0]).($pair[1]) | Where-Object { $_ })
            if ($kept.Count -and $conditions.ContainsKey($pair[0])) { $conditions[$pair[0]][$pair[1]] = $kept }
        }
    }
    if ($ConditionsOnly) { return @{ conditions = $conditions } }
    @{
        displayName   = '{0}{1} for {2}{3}' -f $script:McpBlockPrefix, $ResourceName, $(if ($Subject -eq 'Identities') { 'agent identities' } else { 'agent user accounts' }), $(if ($Mode -eq 'Report-only') { ' (report-only)' } else { '' })
        state         = $(if ($Mode -eq 'On') { 'enabled' } else { 'enabledForReportingButNotEnforced' })
        conditions    = $conditions
        grantControls = @{ operator = 'OR'; builtInControls = @('block') }
    }
}

# Put agents into, or take them out of, this tool's block policies. Items come from ConvertTo-McpBlockItem. Each policy is written
# once however many agents change in it, and a policy left with nobody in it is deleted. An agent moves between the on and the
# report-only policy of a server rather than sitting in both.
function Invoke-McpBlockChange {
    param([object[]]$Items, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $policies = @(Get-CaPoliciesRaw)
    $sets = @{}
    $slot = {
        param([string]$App, [string]$Name, [string]$Subject, [string]$Mode)
        $k = '{0}|{1}|{2}' -f $App.ToLowerInvariant(), $Subject, $Mode
        if (-not $sets.ContainsKey($k)) {
            $p = Find-McpBlockPolicy -Policies $policies -AppId $App -Subject $Subject -Mode $Mode
            $ids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            if ($p) { foreach ($i in (Get-McpBlockSubjectIds -Policy $p -Subject $Subject)) { [void]$ids.Add($i) } }
            $sets[$k] = [pscustomobject]@{ AppId = $App; Name = $Name; Subject = $Subject; Mode = $Mode; Policy = $p; Ids = $ids; Changed = $false; Error = '' }
        }
        $sets[$k]
    }
    $log = New-Object 'System.Collections.Generic.List[object]'; $touched = @{}
    Write-Host ("`nMCP block changes for {0} agent and server pair(s):" -f @($Items).Count) -ForegroundColor Cyan
    foreach ($it in @($Items)) {
        $users = @($it.AgentUserIds | Where-Object { $_ })
        $target = [string]$it.Target
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = $(if ($target) { 'blockmcp' } else { 'unblockmcp' })
            Agent = $it.Agent; AgentId = $it.AgentId; IdentityId = $it.IdentityId; AgentUserIds = ($users -join ';'); Server = $it.Server
            ResourceAppId = $it.ResourceAppId; ResourceName = $it.ResourceName; Mode = $(if ($target) { $target } else { 'Removed' }); WasMode = ''; Policies = ''; Result = ''; Error = ''
        }
        $label = '{0} -> {1}' -f $it.Agent, $it.Server
        if (-not $it.IdentityId -or -not $it.ResourceAppId) {
            $rec.Result = 'Skipped'; $rec.Error = 'No agent identity, or no Entra application for the server.'
            Write-Host ("  SKIP {0}: {1}" -f $label, $rec.Error) -ForegroundColor DarkGray; $log.Add([pscustomobject]$rec); continue
        }
        $subjects = @([pscustomobject]@{ Subject = 'Identities'; Ids = @([string]$it.IdentityId) }) + @(if ($users.Count) { [pscustomobject]@{ Subject = 'Users'; Ids = $users } })
        $mine = [ordered]@{}
        foreach ($s in $subjects) { foreach ($m in 'On', 'Report-only') { $mine["$($s.Subject)|$m"] = & $slot $it.ResourceAppId $it.ResourceName $s.Subject $m } }
        $rec.WasMode = if ($mine['Identities|On'].Ids.Contains([string]$it.IdentityId)) { 'On' } elseif ($mine['Identities|Report-only'].Ids.Contains([string]$it.IdentityId)) { 'Report-only' } else { '' }
        $inPlace = $true
        foreach ($s in $subjects) { foreach ($id in $s.Ids) { foreach ($m in 'On', 'Report-only') { if (($m -eq $target) -ne $mine["$($s.Subject)|$m"].Ids.Contains($id)) { $inPlace = $false } } } }
        if ($inPlace) {
            $rec.Result = 'Skipped'
            $rec.Error = switch ($target) { 'On' { 'Already blocked.' } 'Report-only' { 'Already in report-only.' } default { 'Not in a block policy made by this tool (a policy made by hand is left alone).' } }
            Write-Host ("  SKIP {0}: {1}" -f $label, $rec.Error) -ForegroundColor DarkGray
        }
        elseif (-not (Test-Proceed $label $(switch ($target) { 'On' { 'Block MCP server' } 'Report-only' { 'Block MCP server in report-only mode' } default { 'Remove MCP server block' } }))) { $rec.Result = 'WhatIf' }
        else {
            foreach ($s in $subjects) {
                foreach ($m in 'On', 'Report-only') {
                    $set = $mine["$($s.Subject)|$m"]
                    foreach ($id in $s.Ids) { if ($m -eq $target) { if ($set.Ids.Add($id)) { $set.Changed = $true } } elseif ($set.Ids.Remove($id)) { $set.Changed = $true } }
                }
            }
            $rec.Result = 'Pending'; $touched[$log.Count] = @($mine.Values)
        }
        $log.Add([pscustomobject]$rec)
    }
    foreach ($set in @($sets.Values | Where-Object { $_.Changed })) {
        try {
            if ($set.Ids.Count -eq 0) {
                if ($set.Policy) { Invoke-Graph -Method DELETE -Uri ('{0}/{1}' -f $script:CaPolicyBase, $set.Policy.id) | Out-Null }
            } elseif ($set.Policy) {
                $body = New-McpBlockPolicyBody -AppId $set.AppId -ResourceName $set.Name -Subject $set.Subject -Ids @($set.Ids) -Mode $set.Mode -ConditionsOnly -Existing $set.Policy
                Invoke-Graph -Method PATCH -Uri ('{0}/{1}' -f $script:CaPolicyBase, $set.Policy.id) -Body ($body | ConvertTo-Json -Depth 8) -ContentType 'application/json' | Out-Null
            } else {
                $body = New-McpBlockPolicyBody -AppId $set.AppId -ResourceName $set.Name -Subject $set.Subject -Ids @($set.Ids) -Mode $set.Mode
                $set.Policy = Invoke-Graph -Method POST -Uri $script:CaPolicyBase -Body ($body | ConvertTo-Json -Depth 8) -ContentType 'application/json'
            }
        } catch {
            $msg = $_.Exception.Message
            if ($msg -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $msg += ' (this needs the Policy.ReadWrite.ConditionalAccess permission and the Conditional Access Administrator role)' }
            $set.Error = $msg
        }
    }
    $ok = 0; $fail = 0; $skip = 0
    for ($i = 0; $i -lt $log.Count; $i++) {
        $rec = $log[$i]
        if ($rec.Result -eq 'Skipped') { $skip++ }
        if ($rec.Result -ne 'Pending') { continue }
        $mine = @($touched[$i])
        $bad = @($mine | Where-Object { $_.Changed -and $_.Error })
        $rec.Policies = (@($mine | Where-Object { $_.Mode -eq $rec.Mode } | ForEach-Object {
            if ($_.Policy -and $_.Policy.displayName) { [string]$_.Policy.displayName } else { [string](New-McpBlockPolicyBody -AppId $_.AppId -ResourceName $_.Name -Subject $_.Subject -Ids @('x') -Mode $_.Mode).displayName } }) -join '; ')
        $label = '{0} -> {1}' -f $rec.Agent, $rec.Server
        if ($bad.Count) {
            $rec.Result = 'Failed'; $rec.Error = (@($bad | ForEach-Object { $_.Error }) | Get-Distinct) -join '; '; $fail++
            Write-Host ("  FAIL {0}: {1}" -f $label, $rec.Error) -ForegroundColor Red
        } else {
            $rec.Result = 'Done'; $ok++
            Write-Host ("  OK   {0}: {1}" -f $label, $(switch ($rec.Mode) { 'On' { 'blocked' } 'Report-only' { 'report-only' } default { 'block removed' } })) -ForegroundColor Green
        }
    }
    Write-Host ("Done: {0} changed, {1} skipped, {2} failed." -f $ok, $skip, $fail) -ForegroundColor Cyan
    if ($ok) { Write-Host 'Conditional Access applies at the agent''s next token request; a token already issued stays valid for up to an hour. Report-only blocks nothing and records what would have been blocked in the Entra sign-in logs.' -ForegroundColor Yellow }
    Export-ActionLog -Records $log.ToArray()
    if ($PassThru) { $log.ToArray() }
}

# Undo items from a log of MCP block changes: each pair goes back to the mode it was in before.
function ConvertTo-McpUndoItems {
    param([object[]]$Records)
    @($Records | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'blockmcp', 'unblockmcp' } | ForEach-Object {
        [pscustomobject]@{ Agent = $_.Agent; AgentId = $_.AgentId; IdentityId = $_.IdentityId; AgentUserIds = @(([string]$_.AgentUserIds).Split(';', [StringSplitOptions]::RemoveEmptyEntries))
                           Server = $_.Server; ResourceAppId = $_.ResourceAppId; ResourceName = $_.ResourceName; Target = [string]$_.WasMode }
    })
}

# ---------------------------------------------------------------------------------------------
# MCP permissions: take an MCP server away from an agent, give it one, or allow only a chosen set, in Entra's delegated permission
# grants. An agent holds a server's scope through its own agent identity's grant, or through its blueprint's grant when the
# blueprint passes it on (its inheritable permissions). Each removal uses the narrowest lever that reaches the agent:
#   - the agent identity's own grant: only this agent changes;
#   - the blueprint's inheritance, when every agent identity of the blueprint belongs to this agent: the blueprint stops passing
#     the scope on and keeps its own grant. Agent ID Administrator may change it; a grant needs an application administrator.
#     FromBlueprintGrant takes the scope out of the blueprint's grant instead;
#   - otherwise a Conditional Access block of this agent alone or, when asked to, the shared blueprint's inheritance (or grant),
#     which every agent of that blueprint then loses.
# Granting passes a scope the blueprint holds on again, or adds Tools.ListInvoke.All of a server's own application to the grant of
# each of the agent's identities. The shared Agent Tools scopes are never granted. Only MCP scopes are added or removed; every other
# scope stays as it is.
# ---------------------------------------------------------------------------------------------
$script:GrantBase = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants'
$script:ApplicationBase = 'https://graph.microsoft.com/v1.0/applications'
# Entra's grant ids are base64url strings, not GUIDs.
$script:GrantIdPattern = '^[A-Za-z0-9_-]{1,128}$'
$script:GrantWriteHint = ' (this needs the DelegatedPermissionGrant.ReadWrite.All permission and the Cloud Application Administrator, Application Administrator or Privileged Role Administrator role)'
$script:InheritWriteHint = ' (this needs the AgentIdentityBlueprint.ReadWrite.All permission and the Agent ID Administrator role)'

# A grant's scope list with MCP scopes taken out and added, in its own order and without repeats. Only MCP scopes are taken out
# or added, so every other scope stays; names compare without case.
function Edit-McpScope {
    param([string]$Scope, [string[]]$Remove, [string[]]$Add)
    $drop = @(Get-McpScopes ($Remove -join ' '))
    $out = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in ([string]$Scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries)) { if ($drop -notcontains $s -and $seen.Add($s)) { $out.Add($s) } }
    foreach ($s in (Get-McpScopes ($Add -join ' '))) { if ($seen.Add($s)) { $out.Add($s) } }
    $out -join ' '
}

# Is the text exactly one MCP scope, and nothing else?
function Test-OneMcpScope {
    param([string]$Scope)
    $s = @(Get-McpScopes $Scope)
    $s.Count -eq 1 -and $s[0] -eq $Scope
}

# What planning needs beyond the access report, for the agents being changed: the grant holders of each agent (its own agent
# identities and its blueprint's principal), the other agents of that blueprint, and the servers' service principals. A blueprint's
# agent identity belongs to the catalog agent that names it, or else to the blueprint's own catalog entry.
function Get-McpPermissionContext {
    param([object]$Report, [object[]]$Catalog, [string[]]$AgentIds)
    $byId = @{}; $byIdentity = @{}; $byBlueprint = @{}
    foreach ($p in @($Catalog)) {
        $id = [string]$p.id
        if (-not $byId.ContainsKey($id)) { $byId[$id] = $p }
        if ($p.agentIdentityId) { $byIdentity[([string]$p.agentIdentityId).ToLowerInvariant()] = $id }
        elseif ([string]$p.manifestId -match $script:GuidPattern -and @($p.elementTypes) -contains 'AgenticUserTemplates') {
            $k = ([string]$p.manifestId).ToLowerInvariant()
            if (-not $byBlueprint.ContainsKey($k)) { $byBlueprint[$k] = $id }
        }
    }
    $infos = @{}
    foreach ($a in @($AgentIds | Where-Object { $_ } | Get-Distinct)) {
        $info = $Report.Agents[$a.ToLowerInvariant()]
        if ($info -and $info.Kind -eq 'Agent') { $infos[$a] = $info }
    }
    $made = Get-BlueprintIdentities @($infos.Values | ForEach-Object { $_.BlueprintAppId })
    $objects = Get-BlueprintObjectIds @($infos.Values | ForEach-Object { $_.BlueprintAppId })
    $names = @{}
    foreach ($c in @($Report.Clients.Values)) { $names[([string]$c.Id).ToLowerInvariant()] = [string]$c.Name }
    $holders = @{}
    foreach ($a in $infos.Keys) {
        $info = $infos[$a]; $app = [string]$info.BlueprintAppId
        $mine = @(); $others = @()
        if ($app -and $made.ContainsKey($app) -and $null -eq $made[$app]) { $others = @('other agents (the blueprint''s agent identities could not be read)') }
        foreach ($i in @($(if ($app -and $made.ContainsKey($app)) { $made[$app] }) | Where-Object { $_ })) {
            $names[$i.Id] = $i.Name
            $owner = if ($byIdentity.ContainsKey($i.Id)) { $byIdentity[$i.Id] } elseif ($byBlueprint.ContainsKey($app)) { $byBlueprint[$app] } else { '' }
            if ($owner -eq $a) { $mine += $i.Id }
            elseif ($owner) { $others += [string]$byId[$owner].displayName }
            else { $others += ('{0} (an agent identity not in the catalog)' -f $i.Name) }
        }
        $principal = ''
        if ($info.IdentityKind -eq 'Blueprint') { $principal = ([string]$info.IdentityId).ToLowerInvariant() }
        else {
            $mine = @(([string]$info.IdentityId).ToLowerInvariant())
            $ids = if ($Report.IdentityIds) { $Report.IdentityIds[[string]$info.IdentityId] } else { $null }
            if ($ids -and $ids.Principal) { $principal = ([string]$ids.Principal).ToLowerInvariant() }
        }
        $holders[$a] = [pscustomobject]@{ Identities = @($mine | Where-Object { $_ }); Principal = $principal; BlueprintAppId = $app; Others = @($others | Get-Distinct); IdentityKind = $info.IdentityKind
                                          BlueprintObjectId = $(if ($app -and $objects.ContainsKey($app)) { $objects[$app] } else { '' })
                                          BlueprintName = $(if ($principal -and $names.ContainsKey($principal)) { $names[$principal] } else { $app }) }
    }
    $sps = @{}
    $apps = @($Report.ServerApps.Values | ForEach-Object { [string]$_.AppId } | Where-Object { $_ -ne $script:AgentToolsAppId })
    $found = Get-ServicePrincipalsByAppId -AppIds $apps -Select 'id,appId,displayName,oauth2PermissionScopes' -Activity 'Reading MCP servers'
    foreach ($k in $found.Keys) { $sps[$k.ToLowerInvariant()] = $found[$k] }
    [pscustomobject]@{ Report = $Report; Holders = $holders; ResourceSps = $sps; Names = $names }
}

# One planned change for one agent, server and scope. Change is Remove, Grant, Block (Conditional Access in place of a shared
# blueprint) or None, with the reason in Why. Via says what is written: a grant (Grant is the grant it works on, an existing one or
# what a new one would be) or a blueprint's inheritance (Inherit names the blueprint, the resource and what it passes on now).
function New-McpChange {
    param([object]$Row, [ValidateSet('Remove', 'Grant', 'Block', 'None')][string]$Change, [string]$Lever = '', [string]$Why = '', [object]$Grant, [object]$Inherit, [string]$Scope = '',
          [string]$ClientKind = '', [string]$ClientName = '', [string[]]$Others = @(), [object[]]$BlockItems = @(), [switch]$Shared)
    $on = if ($Inherit) { $Inherit } else { $Grant }
    [pscustomobject]@{
        Agent = $Row.Agent; AgentId = $Row.AgentId; Server = $Row.Server; ServerKey = $Row.ServerKey; Change = $Change; Lever = $Lever; Scope = $Scope; Effect = ''; Why = $Why
        Via = $(if ($Inherit) { 'inheritance' } else { 'grant' })
        ClientId = $(if ($Inherit) { [string]$Inherit.PrincipalId } elseif ($Grant) { [string]$Grant.ClientId } else { '' }); ClientKind = $ClientKind; ClientName = $ClientName
        GrantId = $(if ($Grant -and -not $Inherit) { [string]$Grant.Id } else { '' })
        ResourceId = $(if ($on) { [string]$on.ResourceId } else { '' }); ResourceAppId = $(if ($on) { [string]$on.ResourceAppId } else { '' }); ResourceName = $(if ($on) { [string]$on.ResourceName } else { '' })
        ConsentType = $(if ($Grant -and -not $Inherit) { [string]$Grant.Consent } else { '' }); PrincipalId = $(if ($Grant -and -not $Inherit) { [string]$Grant.PrincipalId } else { '' })
        ScopeBefore = $(if ($Grant -and -not $Inherit) { [string]$Grant.Scope } else { '' }); ScopeAfter = ''; CreateScope = ''
        BlueprintAppId = $(if ($Inherit) { [string]$Inherit.AppId } else { '' }); BlueprintObjectId = $(if ($Inherit) { [string]$Inherit.ObjectId } else { '' })
        PatternBefore = $(if ($Inherit) { ConvertTo-InheritPatternJson $Inherit.Pattern } else { '' }); PatternAfter = ''; Held = $(if ($Inherit) { [string]$Inherit.Held } else { '' })
        SetPattern = ''; ExpectPattern = ''
        Others = @($Others | Where-Object { $_ }); Shared = [bool]$Shared; BlockItems = @($BlockItems | Where-Object { $_ })
    }
}

# What a change of a blueprint's inheritance works on, for one resource: the blueprint, what it passes on now and the scopes its
# principal holds for the resource (what allAllowed stands for).
function New-McpInheritTarget {
    param([object]$Context, [object]$Holder, [string]$ResourceId, [string]$ResourceAppId, [string]$ResourceName)
    $held = Edit-McpScope -Scope ((@($Context.Report.Grants | Where-Object { $_.ClientId -eq $Holder.Principal -and $_.ResourceId -eq $ResourceId } | ForEach-Object { $_.Scope })) -join ' ')
    [pscustomobject]@{ AppId = $Holder.BlueprintAppId; ObjectId = $Holder.BlueprintObjectId; PrincipalId = $Holder.Principal; ResourceId = $ResourceId; ResourceAppId = $ResourceAppId; ResourceName = $ResourceName
                       Pattern = (Get-InheritPattern -Inherit $Context.Report.Inherit[$Holder.BlueprintAppId] -ResourceAppId $ResourceAppId); Held = $held }
}

# The changes that take one server (one row) away from one agent, each through the narrowest lever that reaches it. KeepShared
# leaves the shared Agent Tools scopes alone (allow only, with Agent Tools allowed). FromBlueprintGrant changes a blueprint's grant
# instead of its inheritance. BlockMode is the mode of a Conditional Access fallback.
function Get-McpRemovalChanges {
    param([object]$Context, [object]$Row, [switch]$IncludeSharedBlueprint, [switch]$KeepShared, [switch]$FromBlueprintGrant, [ValidateSet('On', 'Report-only')][string]$BlockMode = 'On')
    $h = if ($Row.AgentId) { $Context.Holders[[string]$Row.AgentId] } else { $null }
    if (-not $h) { return New-McpChange -Row $Row -Change None -Why 'Not a catalog agent. Review its permissions in Entra (Enterprise applications > Permissions).' }
    $toolsRow = $Row.ServerKey -eq 'agenttools'
    $out = New-Object 'System.Collections.Generic.List[object]'
    $blocked = @{}; $sharedOnly = $false
    $others = ($h.Others -join ', ')
    foreach ($g in @($Context.Report.Grants)) {
        $own = $h.Identities -contains $g.ClientId
        if (-not ($own -or ($h.Principal -and $g.ClientId -eq $h.Principal))) { continue }
        $onTools = $g.ResourceAppId -eq $script:AgentToolsAppId
        foreach ($s in $g.Scopes) {
            $hit = if ($onTools) { $s -ne 'Tools.ListInvoke.All' -and ($toolsRow -or (-not $KeepShared -and (ConvertTo-McpServerKey $s) -eq $Row.ServerKey)) }
                   else { -not $toolsRow -and $s -eq 'Tools.ListInvoke.All' -and (ConvertTo-McpServerKey $g.ResourceName) -eq $Row.ServerKey }
            if (-not $hit) { continue }
            $holder = [string]$Context.Names[$g.ClientId]
            if ($own) {
                $out.Add((New-McpChange -Row $Row -Change Remove -Lever 'Agent identity grant' -Grant $g -Scope $s -ClientKind identity -ClientName $holder -Why 'The agent identity''s own grant: only this agent changes.'))
                continue
            }
            # A blueprint scope the blueprint does not pass on never reached the agent.
            if (-not (Test-McpInherited -Inherit $Context.Report.Inherit[$h.BlueprintAppId] -ResourceAppId $g.ResourceAppId -Scope $s)) { continue }
            $alone = $h.Others.Count -eq 0
            if ($alone -or $IncludeSharedBlueprint) {
                $whom = if ($alone) { 'only this agent uses it' } else { "it is removed for $others too" }
                if ($FromBlueprintGrant) {
                    $out.Add((New-McpChange -Row $Row -Change Remove -Lever $(if ($alone) { 'Blueprint grant' } else { 'Shared blueprint grant' }) -Grant $g -Scope $s -ClientKind blueprint -ClientName $holder `
                        -Others $h.Others -Shared:(-not $alone) -Why "Taken out of the blueprint's own grant; $whom."))
                } elseif (-not $h.BlueprintObjectId) {
                    $out.Add((New-McpChange -Row $Row -Change None -Grant $g -ClientKind blueprint -ClientName $holder -Why 'The blueprint''s application could not be read, so its inheritance cannot be changed. -FromBlueprintGrant changes its grant instead.'))
                } else {
                    $target = New-McpInheritTarget -Context $Context -Holder $h -ResourceId $g.ResourceId -ResourceAppId $g.ResourceAppId -ResourceName $g.ResourceName
                    $out.Add((New-McpChange -Row $Row -Change Remove -Lever $(if ($alone) { 'Blueprint inheritance' } else { 'Shared blueprint inheritance' }) -Inherit $target -Scope $s -ClientKind blueprint `
                        -ClientName $h.BlueprintName -Others $h.Others -Shared:(-not $alone) -Why "The blueprint stops passing it to its agent identities and keeps its own grant; $whom."))
                }
            } elseif ($onTools -and -not $toolsRow) {
                $sharedOnly = $true
            } elseif (-not $blocked.ContainsKey($g.ResourceAppId)) {
                $blocked[$g.ResourceAppId] = $true
                $items = @(foreach ($i in $(if ($h.IdentityKind -eq 'Blueprint') { $h.Identities } else { @([string]$Row.IdentityId) })) {
                    [pscustomobject]@{ Agent = $Row.Agent; AgentId = $Row.AgentId; IdentityId = $i; AgentUserIds = @($Context.Report.AgentUsers[$i.ToLowerInvariant()] | Where-Object { $_ })
                                       Server = $Row.Server; ResourceAppId = $g.ResourceAppId; ResourceName = $g.ResourceName; Target = $BlockMode }
                })
                $out.Add($(if ($items.Count) {
                    New-McpChange -Row $Row -Change Block -Lever 'Conditional Access' -Grant $g -ClientKind blueprint -ClientName $holder -Others $h.Others -BlockItems $items -Shared `
                        -Why "The blueprint's grant is shared with $others, so it stays; this agent alone is blocked from the server with Conditional Access."
                } else {
                    New-McpChange -Row $Row -Change None -Grant $g -ClientKind blueprint -ClientName $holder -Others $h.Others -Shared `
                        -Why "Every agent identity of this blueprint belongs to another catalog agent ($others). Change it on those agents."
                }))
            }
        }
    }
    if ($sharedOnly) {
        $out.Add((New-McpChange -Row $Row -Change None -Others $h.Others -Shared -Why ("It reaches this server only through the shared permission, inherited from a blueprint that {0} also use. Remove it from the blueprint for all of them, or remove the Agent Tools (shared permission) row, which blocks every shared server for this agent alone." -f $others)))
    }
    if ($out.Count -eq 0) {
        $why = if ($KeepShared -and $Row.Shared) { 'It reaches this server only through the shared permission, which stays allowed.' }
               elseif ($Row.NotInherited -and -not $Row.Granted) { 'Its blueprint holds this permission but does not pass it to the agent, so there is nothing to remove.' }
               elseif ($Row.Via -like '*Power Platform connector*') { 'It reaches this server through a Power Platform connector, which has no Entra permission. Use a Power Platform data policy, or remove the tool from the agent.' }
               else { 'The agent holds no Entra permission for this server.' }
        $out.Add((New-McpChange -Row $Row -Change None -Why $why))
    }
    $out.ToArray()
}

# The changes that give one agent one server: Tools.ListInvoke.All of the server's own application. When the blueprint already holds
# it, only this agent uses the blueprint and its inheritance leaves it out, the blueprint passes it on again. Otherwise it is added
# to the grant of each of the agent's identities that does not hold it yet (a new grant for everyone when the identity has none);
# for a blueprint catalog entry that means each of its agent identities, never the blueprint's grant.
function Get-McpGrantChanges {
    param([object]$Context, [object]$Row)
    $h = if ($Row.AgentId) { $Context.Holders[[string]$Row.AgentId] } else { $null }
    if (-not $h) { return New-McpChange -Row $Row -Change None -Why 'Not a catalog agent.' }
    if ($Row.ServerKey -eq 'agenttools' -or ($Row.ResourceAppId -and $Row.ResourceAppId -eq $script:AgentToolsAppId)) {
        return New-McpChange -Row $Row -Change None -Why 'The shared permission (Agent Tools) is not granted. Grant the server''s own application instead.'
    }
    if (-not $Row.ResourceAppId) { return New-McpChange -Row $Row -Change None -Why "No MCP server called '$($Row.Server)' with an application of its own is known in this tenant." }
    $sp = $Context.ResourceSps[([string]$Row.ResourceAppId).ToLowerInvariant()]
    if (-not $sp) { return New-McpChange -Row $Row -Change None -Why 'The server''s application has no service principal in this tenant.' }
    if (@($sp.oauth2PermissionScopes | ForEach-Object { [string]$_.value }) -notcontains 'Tools.ListInvoke.All') { return New-McpChange -Row $Row -Change None -Why 'The application does not publish Tools.ListInvoke.All, so it is not an MCP server.' }
    if ($h.Identities.Count -eq 0) { return New-McpChange -Row $Row -Change None -Why 'The agent has no agent identity to grant to.' }
    $resource = ([string]$sp.id).ToLowerInvariant()
    $grants = @($Context.Report.Grants | Where-Object { $_.ResourceId -eq $resource })
    $bpHolds = $h.Principal -and @($grants | Where-Object { $_.ClientId -eq $h.Principal -and $_.Scopes -contains 'Tools.ListInvoke.All' }).Count
    $inherited = $bpHolds -and (Test-McpInherited -Inherit $Context.Report.Inherit[$h.BlueprintAppId] -ResourceAppId $Row.ResourceAppId -Scope 'Tools.ListInvoke.All')
    if ($bpHolds -and -not $inherited -and $h.Others.Count -eq 0 -and $h.BlueprintObjectId) {
        $target = New-McpInheritTarget -Context $Context -Holder $h -ResourceId $resource -ResourceAppId ([string]$sp.appId) -ResourceName ([string]$sp.displayName)
        if ($target.Pattern.Present) {
            return New-McpChange -Row $Row -Change Grant -Lever 'Blueprint inheritance' -Inherit $target -Scope 'Tools.ListInvoke.All' -ClientKind blueprint -ClientName $h.BlueprintName `
                -Why 'The blueprint already holds it, so it passes it to its agent identities again; only this agent uses the blueprint.'
        }
    }
    $out = @(foreach ($i in $h.Identities) {
        $mine = @($grants | Where-Object { $_.ClientId -eq $i })
        if ($inherited -or @($mine | Where-Object { $_.Scopes -contains 'Tools.ListInvoke.All' }).Count) { continue }
        $existing = @($mine | Where-Object { $_.Consent -eq 'AllPrincipals' })[0]
        $target = if ($existing) { $existing } else {
            [pscustomobject]@{ Id = ''; ClientId = $i; ResourceId = $resource; ResourceAppId = [string]$sp.appId; ResourceName = [string]$sp.displayName; Consent = 'AllPrincipals'; PrincipalId = ''; Scope = '' }
        }
        $name = if ($Context.Names.ContainsKey($i)) { $Context.Names[$i] } else { $Row.Agent }
        New-McpChange -Row $Row -Change Grant -Lever 'Agent identity grant' -Grant $target -Scope 'Tools.ListInvoke.All' -ClientKind identity -ClientName $name `
            -Why ('Granted to the agent identity for every user it acts for.{0}' -f $(if ($Row.Block) { ' A Conditional Access block of this server still applies; -UnblockMcp without -Via Permission removes it.' } else { '' }))
    })
    if ($out.Count -eq 0) { return New-McpChange -Row $Row -Change None -Why $(if ($inherited) { 'The agent already holds it through its blueprint.' } else { 'The agent already holds it.' }) }
    $out
}

# Fill in what each planned change does: the scopes a grant keeps, a grant deleted because nothing is left or a new grant, and what
# a blueprint passes on afterwards.
function Set-McpPlanOutcome {
    param([object[]]$Plan)
    $short = { param([string[]]$List, [string]$Many) if ($List.Count -le 3) { $List -join ', ' } else { "$($List.Count) $Many" } }
    foreach ($grp in @($Plan | Where-Object { $_.Change -eq 'Remove' -and $_.Via -eq 'grant' } | Group-Object GrantId)) {
        $after = Edit-McpScope -Scope $grp.Group[0].ScopeBefore -Remove @($grp.Group | ForEach-Object { $_.Scope })
        $left = @($after.Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
        $effect = if ($left.Count -eq 0) { 'Removed; the grant is deleted, nothing else is in it' } else { "Removed; the grant keeps $(& $short $left 'other scopes')" }
        foreach ($c in $grp.Group) { $c.ScopeAfter = $after; $c.Effect = $effect }
    }
    foreach ($c in @($Plan | Where-Object { $_.Change -eq 'Grant' -and $_.Via -eq 'grant' })) { $c.ScopeAfter = Edit-McpScope -Scope $c.ScopeBefore -Add $c.Scope; $c.Effect = if ($c.GrantId) { 'Granted; added to its grant' } else { 'Granted in a new grant' } }
    foreach ($grp in @($Plan | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'inheritance' } | Group-Object { '{0}|{1}|{2}' -f $_.Change, $_.BlueprintAppId, $_.ResourceAppId })) {
        $first = $grp.Group[0]
        $scopes = @($grp.Group | ForEach-Object { $_.Scope })
        $before = ConvertFrom-InheritPatternJson $first.PatternBefore
        $after = if ($first.Change -eq 'Grant') { Edit-InheritPattern -Pattern $before -Add $scopes } else { Edit-InheritPattern -Pattern $before -Remove $scopes -Held @(([string]$first.Held).Split(' ', [StringSplitOptions]::RemoveEmptyEntries)) }
        $effect = if ($first.Change -eq 'Grant') { 'Passed on by the blueprint again' }
                  elseif ($after.Kind -eq 'noScopes') { 'No longer passed on; the blueprint passes nothing for this server' }
                  else { "No longer passed on; the blueprint still passes $(& $short @($after.Scopes) 'scopes')" }
        foreach ($c in $grp.Group) { $c.PatternAfter = ConvertTo-InheritPatternJson $after; $c.Effect = $effect }
    }
    foreach ($c in @($Plan | Where-Object { $_.Change -eq 'Block' })) { $c.Effect = if ($c.BlockItems[0].Target -eq 'Report-only') { 'Blocked in report-only mode' } else { 'Blocked' } }
    foreach ($c in @($Plan | Where-Object { $_.Change -eq 'None' })) { $c.Effect = 'No change' }
}

# The plan for removing some rows and granting others. A row of an agent that is not in the context gets a None change.
function New-McpPermissionPlan {
    param([object]$Context, [object[]]$RemoveRows, [object[]]$GrantRows, [switch]$IncludeSharedBlueprint, [switch]$KeepShared, [switch]$FromBlueprintGrant,
          [ValidateSet('On', 'Report-only')][string]$BlockMode = 'On')
    $plan = @(foreach ($r in @($RemoveRows | Where-Object { $_ })) {
                  Get-McpRemovalChanges -Context $Context -Row $r -IncludeSharedBlueprint:$IncludeSharedBlueprint -KeepShared:$KeepShared -FromBlueprintGrant:$FromBlueprintGrant -BlockMode $BlockMode }
              foreach ($r in @($GrantRows | Where-Object { $_ })) { Get-McpGrantChanges -Context $Context -Row $r })
    Set-McpPlanOutcome $plan
    $plan
}

# The write permissions a plan needs, asked for only once it is confirmed.
function Get-McpPlanScopes {
    param([object[]]$Plan)
    if (@($Plan | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'grant' }).Count) { 'DelegatedPermissionGrant.ReadWrite.All' }
    if (@($Plan | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'inheritance' }).Count) { 'AgentIdentityBlueprint.ReadWrite.All' }
    if (@($Plan | Where-Object { $_.Change -eq 'Block' }).Count) { 'Policy.ReadWrite.ConditionalAccess' }
}

# Allow only: the rows of one agent to remove (every server it holds that is not allowed) and, with GrantMissing, to grant (every
# allowed server it does not hold). AllowKeys are server keys; 'agenttools' among them keeps the shared permission.
function Select-McpAllowOnlyRows {
    param([object]$Report, [object]$Package, [string[]]$AllowKeys, [switch]$GrantMissing)
    $allow = @($AllowKeys | Where-Object { $_ })
    $remove = @($Report.Rows | Where-Object { $_.AgentId -eq $Package.id -and $_.ServerKey -ne 'agenttools' -and $_.Granted -and $allow -notcontains $_.ServerKey })
    $grant = @(if ($GrantMissing) { Resolve-McpBlockRows -Report $Report -Packages @($Package) -Servers @($allow | Where-Object { $_ -ne 'agenttools' }) | Where-Object { -not $_.Granted } })
    [pscustomobject]@{ Remove = $remove; Grant = $grant }
}

# Lines that explain a plan: what a grant needs besides the permission, when a change takes effect, and who else a shared
# blueprint reaches.
function Get-McpPlanNotes {
    param([object[]]$Plan)
    if (@($Plan | Where-Object { $_.Change -eq 'Grant' }).Count) { 'A grant gives the permission only. The agent''s code or manifest (its ToolingManifest.json or MCP configuration) must also declare the server before the agent can call it.' }
    if (@($Plan | Where-Object { $_.Change -in 'Remove', 'Block', 'Grant' }).Count) { 'A change applies when the agent next asks for a token; a token already issued keeps its permissions for up to an hour.' }
    if (@($Plan | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'inheritance' }).Count) { 'Changing what a blueprint passes on needs the Agent ID Administrator role (AgentIdentityBlueprint.ReadWrite.All).' }
    if (@($Plan | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'grant' }).Count) { 'Changing a grant needs the Cloud Application Administrator or Application Administrator role (DelegatedPermissionGrant.ReadWrite.All).' }
    foreach ($c in @($Plan | Where-Object { $_.Lever -in 'Shared blueprint grant', 'Shared blueprint inheritance' } | Group-Object Agent | ForEach-Object { $_.Group[0] })) {
        '{0}: the blueprint is shared with {1}, so the permission is removed for them too.' -f $c.Agent, ($c.Others -join ', ')
    }
}

# Change the grants and inheritances the plan names, then block where it falls back to Conditional Access. Each grant or inheritance
# is read again first and written once, however many scopes change in it: for a grant a PATCH with the scopes that stay, a DELETE
# when none would, or a POST for a new grant; for an inheritance a PATCH of what the blueprint passes on. One log record per scope.
function Invoke-McpPermissionChange {
    param([object[]]$Changes, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $log = New-Object 'System.Collections.Generic.List[object]'
    $live = @{}
    $grantsOf = {
        param([string]$Client)
        if (-not $live.ContainsKey($Client)) { $live[$Client] = @(Get-GraphAll -Uri ("{0}?`$filter=clientId eq '{1}'" -f $script:GrantBase, $Client)) }
        $live[$Client]
    }
    $passes = @{}
    $inheritOf = {
        param([string]$Blueprint)
        if (-not $passes.ContainsKey($Blueprint)) { $passes[$Blueprint] = @(Get-GraphAll -Uri ('{0}/{1}/microsoft.graph.agentIdentityBlueprint/inheritablePermissions' -f $script:ApplicationBase, $Blueprint)) }
        $passes[$Blueprint]
    }
    $writes = @($Changes | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'grant' -and $_.ClientId -match $script:GuidPattern -and $_.ResourceId -match $script:GuidPattern -and (Test-OneMcpScope $_.Scope) })
    $inherits = @($Changes | Where-Object { $_.Change -in 'Remove', 'Grant' -and $_.Via -eq 'inheritance' -and $_.BlueprintObjectId -match $script:GuidPattern -and $_.ResourceAppId -match $script:GuidPattern -and (Test-OneMcpScope $_.Scope) })
    $all = @($writes) + @($inherits)
    if ($all.Count) { Write-Host ("`nMCP permission changes for {0} agent and server pair(s):" -f @($all | ForEach-Object { "$($_.AgentId)|$($_.Server)" } | Get-Distinct).Count) -ForegroundColor Cyan }
    foreach ($grp in @($writes | Group-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.Change, $_.ClientId.ToLowerInvariant(), $_.ResourceId.ToLowerInvariant(), $_.ConsentType, $_.PrincipalId })) {
        $first = $grp.Group[0]
        $adding = $first.Change -eq 'Grant'
        $principal = if ($first.ConsentType -eq 'Principal') { [string]$first.PrincipalId } else { '' }
        $wanted = @($grp.Group | ForEach-Object { [string]$_.Scope } | Get-Distinct)
        $readError = ''; $current = $null
        try {
            $current = @(& $grantsOf $first.ClientId | Where-Object {
                ([string]$_.resourceId) -eq $first.ResourceId -and [string]$_.consentType -eq $first.ConsentType -and [string]$_.principalId -eq $principal })[0]
        } catch { $readError = $_.Exception.Message }
        $before = if ($current) { Edit-McpScope -Scope ([string]$current.scope) } else { '' }
        $held = @($before.Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
        $todo = @($wanted | Where-Object { ($held -contains $_) -ne $adding })
        $created = $adding -and -not $current -and -not $readError
        # A grant made again holds only MCP scopes: those asked for and, on an undo, those it held when it was deleted.
        $after = if ($created) { Edit-McpScope -Add (@($grp.Group | ForEach-Object { $_.CreateScope }) + $todo) }
                 elseif ($adding) { Edit-McpScope -Scope $before -Add $todo }
                 else { Edit-McpScope -Scope $before -Remove $todo }
        $logged = if ($created) { @($after.Split(' ', [StringSplitOptions]::RemoveEmptyEntries)) } else { $wanted }
        $recs = foreach ($s in $logged) {
            $c = @($grp.Group | Where-Object { $_.Scope -eq $s })[0]
            if (-not $c) { $c = $first }
            [pscustomobject][ordered]@{
                Timestamp = (Get-LogTimestamp); Operator = $who; Action = $(if ($adding) { 'grantmcpscope' } else { 'revokemcpscope' }); Agent = $c.Agent; AgentId = $c.AgentId; Server = $c.Server; Lever = $c.Lever
                GrantId = $(if ($current) { [string]$current.id } else { '' }); ClientId = $first.ClientId; ClientKind = $first.ClientKind; ClientName = $first.ClientName
                ResourceId = $first.ResourceId; ResourceAppId = $first.ResourceAppId; ResourceName = $first.ResourceName; ConsentType = $first.ConsentType; PrincipalId = $principal
                Scope = $s; ScopeBefore = $before; ScopeAfter = $before; Created = $false; Deleted = $false; Result = ''; Error = ''
            }
        }
        $label = "{0}: {1}'s grant on {2}" -f ((@($grp.Group | ForEach-Object { $_.Agent }) | Get-Distinct) -join ', '), $first.ClientName, $first.ResourceName
        $verb = if ($adding) { 'Grant MCP permission {0}{1}' -f ($todo -join ', '), $(if ($created) { ' in a new grant' } else { '' }) }
                else { 'Remove MCP permission {0}{1}' -f ($todo -join ', '), $(if ($after) { '' } else { ' and delete the grant, which holds nothing else' }) }
        $result = 'Skipped'; $writeError = ''
        if ($readError) { $result = 'Failed' }
        elseif ($todo.Count -and -not (Test-Proceed $label $verb)) { $result = 'WhatIf' }
        elseif ($todo.Count) {
            try {
                if ($created) {
                    $body = @{ clientId = $first.ClientId; consentType = $first.ConsentType; principalId = $(if ($principal) { $principal } else { $null }); resourceId = $first.ResourceId; scope = $after }
                    $new = Invoke-Graph -Method POST -Uri $script:GrantBase -Body ($body | ConvertTo-Json) -ContentType 'application/json'
                    foreach ($r in $recs) { $r.GrantId = [string]$new.id; $r.Created = $true }
                } elseif (-not $after) {
                    Invoke-Graph -Method DELETE -Uri ('{0}/{1}' -f $script:GrantBase, [uri]::EscapeDataString([string]$current.id)) | Out-Null
                    foreach ($r in $recs) { $r.Deleted = $true }
                } else {
                    Invoke-Graph -Method PATCH -Uri ('{0}/{1}' -f $script:GrantBase, [uri]::EscapeDataString([string]$current.id)) -Body (@{ scope = $after } | ConvertTo-Json) -ContentType 'application/json' | Out-Null
                }
                $result = 'Done'
            } catch {
                $writeError = $_.Exception.Message
                if ($writeError -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $writeError += $script:GrantWriteHint }
                $result = 'Failed'
            }
        }
        foreach ($r in @($recs)) {
            $s = $r.Scope
            $changed = $created -or $todo -contains $s
            $r.Result = if ($readError) { 'Failed' } elseif (-not $changed) { 'Skipped' } else { $result }
            if ($r.Result -eq 'Done') { $r.ScopeAfter = $after }
            $r.Error = switch ($r.Result) { 'Failed' { "$readError$writeError" } 'Skipped' { if ($adding) { 'Already granted.' } else { 'Already removed.' } } default { '' } }
            $text = switch ($r.Result) {
                'Done' { if ($adding) { "$s granted to $($r.ClientName)$(if ($r.Created) { ' (new grant)' })" } else { "$s removed from $($r.ClientName)$(if ($r.Deleted) { ' (grant deleted, it held nothing else)' })" } }
                'WhatIf' { '' }
                default { $r.Error }
            }
            if ($text) {
                $tag = switch ($r.Result) { 'Done' { 'OK  ' } 'Failed' { 'FAIL' } default { 'SKIP' } }
                Write-Host ("  {0} {1} -> {2}: {3}" -f $tag, $r.Agent, $r.Server, $text) -ForegroundColor $(switch ($r.Result) { 'Done' { 'Green' } 'Failed' { 'Red' } default { 'DarkGray' } })
            }
            $log.Add($r)
        }
    }
    # Group-Object sorts its groups; an undo must run in the order given, latest change first.
    $byEntry = [ordered]@{}
    foreach ($c in $inherits) {
        $k = '{0}|{1}|{2}|{3}|{4}' -f $c.Change, $c.BlueprintObjectId.ToLowerInvariant(), $c.ResourceAppId.ToLowerInvariant(), $c.SetPattern, $c.ExpectPattern
        if (-not $byEntry.Contains($k)) { $byEntry[$k] = New-Object 'System.Collections.Generic.List[object]' }
        $byEntry[$k].Add($c)
    }
    foreach ($k in @($byEntry.Keys)) {
        $group = $byEntry[$k].ToArray()
        $first = $group[0]
        $adding = $first.Change -eq 'Grant'
        $wanted = @($group | ForEach-Object { [string]$_.Scope } | Get-Distinct)
        $readError = ''; $writeError = ''; $skip = ''; $now = $null; $after = $null; $todo = @()
        try {
            $now = Get-InheritPattern -Inherit @(& $inheritOf $first.BlueprintObjectId) -ResourceAppId $first.ResourceAppId
            if ($first.SetPattern) {
                # An undo puts back exactly what the run found, and only while the inheritance is still what the run left.
                $after = ConvertFrom-InheritPatternJson $first.SetPattern
                $todo = $wanted
                $skip = if (-not $after) { 'What to put back is not an inheritance the tool writes.' }
                        elseif (Test-InheritPatternSame $now $after) { 'Already as before the run.' }
                        elseif (-not $now.Present -or -not (Test-InheritPatternSame $now (ConvertFrom-InheritPatternJson $first.ExpectPattern))) { 'The inheritance changed after the run, so it is left as it is.' }
            } else {
                $todo = @($wanted | Where-Object { (Test-InheritPasses -Pattern $now -Scope $_) -ne $adding })
                $held = if (-not $adding -and $now.Kind -eq 'allAllowed' -and $first.ClientId -match $script:GuidPattern) {
                    @(& $grantsOf $first.ClientId | Where-Object { ([string]$_.resourceId) -eq $first.ResourceId } | ForEach-Object { ([string]$_.scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries) })
                } else { @() }
                $after = if ($adding) { Edit-InheritPattern -Pattern $now -Add $todo } else { Edit-InheritPattern -Pattern $now -Remove $todo -Held $held }
                $skip = if (-not $now.Present) { $(if ($adding) { 'The blueprint passes nothing on for this server; grant it to the agent identity instead.' } else { 'Not passed on.' }) }
                        elseif ($todo.Count -eq 0) { $(if ($adding) { 'Already passed on.' } else { 'Not passed on.' }) }
            }
        } catch { $readError = $_.Exception.Message }
        $before = if ($now) { ConvertTo-InheritPatternJson $now } else { '' }
        $recs = foreach ($s in $wanted) {
            $c = @($group | Where-Object { $_.Scope -eq $s })[0]
            [pscustomobject][ordered]@{
                Timestamp = (Get-LogTimestamp); Operator = $who; Action = $(if ($adding) { 'grantmcpinherit' } else { 'revokemcpinherit' }); Agent = $c.Agent; AgentId = $c.AgentId; Server = $c.Server; Lever = $c.Lever
                BlueprintAppId = $first.BlueprintAppId; BlueprintObjectId = $first.BlueprintObjectId; BlueprintName = $first.ClientName; ResourceAppId = $first.ResourceAppId; ResourceName = $first.ResourceName
                Scope = $s; PatternBefore = $before; PatternAfter = $before; Result = ''; Error = ''
            }
        }
        $label = "{0}: {1}'s inheritance for {2}" -f ((@($group | ForEach-Object { $_.Agent }) | Get-Distinct) -join ', '), $first.ClientName, $first.ResourceName
        $verb = if ($first.SetPattern) { 'Restore what the blueprint passed on before' } elseif ($adding) { 'Pass on MCP permission {0} again' -f ($todo -join ', ') } else { 'Stop passing on MCP permission {0}' -f ($todo -join ', ') }
        $result = if ($readError) { 'Failed' } elseif ($skip) { 'Skipped' } elseif (-not (Test-Proceed $label $verb)) { 'WhatIf' } else { '' }
        if (-not $result) {
            try {
                Invoke-Graph -Method PATCH -Uri ('{0}/{1}/microsoft.graph.agentIdentityBlueprint/inheritablePermissions/{2}' -f $script:ApplicationBase, $first.BlueprintObjectId, $first.ResourceAppId) `
                    -Body (New-InheritPatternBody $after) -ContentType 'application/json' | Out-Null
                [void]$passes.Remove($first.BlueprintObjectId)
                $result = 'Done'
            } catch {
                $writeError = $_.Exception.Message
                if ($writeError -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $writeError += $script:InheritWriteHint }
                $result = 'Failed'
            }
        }
        foreach ($r in @($recs)) {
            $s = $r.Scope
            $r.Result = if ($result -in 'Done', 'WhatIf' -and $todo -notcontains $s) { 'Skipped' } else { $result }
            if ($r.Result -eq 'Done') { $r.PatternAfter = ConvertTo-InheritPatternJson $after }
            $r.Error = switch ($r.Result) { 'Failed' { "$readError$writeError" } 'Skipped' { if ($skip) { $skip } elseif ($adding) { 'Already passed on.' } else { 'Not passed on.' } } default { '' } }
            $text = switch ($r.Result) {
                'Done' { if ($first.SetPattern) { "$s restored: $($first.ClientName) passes on what it did before" } elseif ($adding) { "$s passed on by $($first.ClientName) again" } else { "$s no longer passed on by $($first.ClientName)" } }
                'WhatIf' { '' }
                default { $r.Error }
            }
            if ($text) {
                $tag = switch ($r.Result) { 'Done' { 'OK  ' } 'Failed' { 'FAIL' } default { 'SKIP' } }
                Write-Host ("  {0} {1} -> {2}: {3}" -f $tag, $r.Agent, $r.Server, $text) -ForegroundColor $(switch ($r.Result) { 'Done' { 'Green' } 'Failed' { 'Red' } default { 'DarkGray' } })
            }
            $log.Add($r)
        }
    }
    if ($all.Count) {
        Write-Host ("Done: {0} scope(s) changed, {1} skipped, {2} failed." -f @($log | Where-Object Result -eq 'Done').Count, @($log | Where-Object Result -eq 'Skipped').Count, @($log | Where-Object Result -eq 'Failed').Count) -ForegroundColor Cyan
        if (@($log | Where-Object Result -eq 'Done').Count) { Write-Host 'Entra applies a changed permission at the agent''s next token request; a token already issued keeps its permissions for up to an hour.' -ForegroundColor Yellow }
    }
    Export-ActionLog -Records $log.ToArray()
    $blocks = @($Changes | Where-Object { $_.Change -eq 'Block' } | ForEach-Object { $_.BlockItems })
    $blockLog = if ($blocks.Count) { @(Invoke-McpBlockChange -Items $blocks -PassThru) } else { @() }
    if ($PassThru) { @($log.ToArray()) + $blockLog }
}

# Undo changes from a log of MCP permission changes: a removed scope is added back to its grant (a deleted grant is created again
# with the scopes it held), and an added scope is removed again (with its grant when nothing else is left in it). A changed
# inheritance is set back to exactly what it was, latest change first.
function ConvertTo-McpPermissionUndoChanges {
    param([object[]]$Records)
    $done = @($Records | Where-Object { $_.Result -eq 'Done' })
    [array]::Reverse($done)
    foreach ($r in @($done | Where-Object { $_.Action -in 'revokemcpinherit', 'grantmcpinherit' })) {
        $target = [pscustomobject]@{ AppId = [string]$r.BlueprintAppId; ObjectId = ([string]$r.BlueprintObjectId).ToLowerInvariant(); PrincipalId = ''; ResourceId = ''; ResourceAppId = ([string]$r.ResourceAppId).ToLowerInvariant()
                                     ResourceName = [string]$r.ResourceName; Pattern = (ConvertFrom-InheritPatternJson ([string]$r.PatternAfter)); Held = '' }
        if (-not $target.Pattern) { continue }
        $c = New-McpChange -Row ([pscustomobject]@{ Agent = $r.Agent; AgentId = $r.AgentId; Server = $r.Server; ServerKey = '' }) -Change $(if ($r.Action -eq 'revokemcpinherit') { 'Grant' } else { 'Remove' }) -Lever 'Undo' `
                 -Inherit $target -Scope ([string]$r.Scope) -ClientKind blueprint -ClientName ([string]$r.BlueprintName)
        $c.SetPattern = [string]$r.PatternBefore; $c.ExpectPattern = [string]$r.PatternAfter; $c.PatternAfter = [string]$r.PatternBefore
        $c
    }
    @($done | Where-Object { $_.Action -in 'revokemcpscope', 'grantmcpscope' } | ForEach-Object {
        $restore = $_.Action -eq 'revokemcpscope'
        $grant = [pscustomobject]@{ Id = [string]$_.GrantId; ClientId = ([string]$_.ClientId).ToLowerInvariant(); ResourceId = ([string]$_.ResourceId).ToLowerInvariant(); ResourceAppId = [string]$_.ResourceAppId
                                    ResourceName = [string]$_.ResourceName; Consent = [string]$_.ConsentType; PrincipalId = [string]$_.PrincipalId; Scope = [string]$_.ScopeAfter }
        $c = New-McpChange -Row ([pscustomobject]@{ Agent = $_.Agent; AgentId = $_.AgentId; Server = $_.Server; ServerKey = '' }) -Change $(if ($restore) { 'Grant' } else { 'Remove' }) -Lever 'Undo' `
                 -Grant $grant -Scope ([string]$_.Scope) -ClientKind ([string]$_.ClientKind) -ClientName ([string]$_.ClientName)
        $c.ScopeAfter = [string]$_.ScopeBefore
        if ($restore -and [string]$_.Deleted -eq 'True') { $c.CreateScope = [string]$_.ScopeBefore }
        $c
    })
}

# The undo changes Entra confirms: the client is an agent identity or blueprint principal of the kind logged, the resource is the
# MCP server logged and publishes the scope, a one-user grant names an agent user, and the scopes logged before and after hold
# nothing but MCP scopes and what the grant holds now. A log edited to reach another permission or another principal is refused.
function Select-McpPermissionUndoChanges {
    param([object[]]$Changes)
    Select-McpInheritUndoChanges @($Changes | Where-Object { $_ -and $_.Via -eq 'inheritance' })
    $items = @($Changes | Where-Object { $_ -and $_.Via -eq 'grant' -and $_.ClientId -match $script:GuidPattern -and $_.ResourceId -match $script:GuidPattern })
    if ($items.Count -eq 0) { return }
    $clients = Invoke-GraphBatch -Version beta -Requests @($items | ForEach-Object { $_.ClientId } | Get-Distinct | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_`?`$select=id" } }) -Activity 'Checking the agents in the log'
    $resources = Invoke-GraphBatch -Requests @($items | ForEach-Object { $_.ResourceId } | Get-Distinct | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_`?`$select=id,appId,oauth2PermissionScopes" } }) -Activity 'Checking the MCP servers in the log'
    $agentUsers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if (@($items | Where-Object { $_.ConsentType -eq 'Principal' }).Count) { foreach ($list in @((Get-AgentUserIdsByIdentity).Values)) { foreach ($u in @($list)) { [void]$agentUsers.Add([string]$u) } } }
    $live = @{}
    foreach ($it in $items) {
        $c = $clients[$it.ClientId]; $r = $resources[$it.ResourceId]
        $type = if ($c -and $c.Status -eq 200) { [string]$c.Body.'@odata.type' } else { '' }
        $sp = if ($r -and $r.Status -eq 200) { $r.Body } else { $null }
        $published = @($sp.oauth2PermissionScopes | ForEach-Object { [string]$_.value })
        $tools = [string]$sp.appId -eq $script:AgentToolsAppId
        $why = if ($type -notmatch $(if ($it.ClientKind -eq 'blueprint') { 'agentIdentityBlueprintPrincipal$' } else { '\.agentIdentity$' })) { 'the client is not the agent identity or blueprint logged' }
               elseif (-not $sp -or [string]$sp.appId -ne $it.ResourceAppId) { 'the resource is not the application logged' }
               elseif (-not ($tools -or $published -contains 'Tools.ListInvoke.All')) { 'the resource is not an MCP server' }
               elseif (-not (Test-OneMcpScope $it.Scope) -or $published -notcontains $it.Scope) { 'the server does not publish that scope' }
               elseif ($it.ConsentType -eq 'Principal' -and -not $agentUsers.Contains([string]$it.PrincipalId)) { 'the user of the grant is not an agent user' }
        if (-not $why) {
            if (-not $live.ContainsKey($it.ClientId)) { $live[$it.ClientId] = @(Get-GraphAll -Uri ("{0}?`$filter=clientId eq '{1}'" -f $script:GrantBase, $it.ClientId)) }
            $now = @($live[$it.ClientId] | Where-Object { ([string]$_.resourceId) -eq $it.ResourceId -and [string]$_.consentType -eq $it.ConsentType -and [string]$_.principalId -eq [string]$it.PrincipalId })[0]
            $held = @(([string]$now.scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
            $extra = @(@($it.ScopeBefore, $it.ScopeAfter, $it.CreateScope) -join ' ' -split ' ' | Where-Object { $_ -and @(Get-McpScopes $_).Count -eq 0 -and $held -notcontains $_ })
            if ($extra.Count) { $why = "the scopes logged hold $($extra -join ', '), which is neither an MCP scope nor in the grant now" }
            elseif (@(([string]$it.CreateScope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $published -notcontains $_ }).Count) { $why = 'the grant to create holds a scope the server does not publish' }
        }
        if ($why) { Write-Warning ("Undo leaves out {0} / {1} ({2}): {3}." -f $it.Agent, $it.Server, $it.Scope, $why); continue }
        $it
    }
}

# The inheritance undo changes Entra confirms: the application is the agent identity blueprint logged, and the resource is an MCP
# server that publishes the scope and every scope both logged inheritances name.
function Select-McpInheritUndoChanges {
    param([object[]]$Changes)
    $items = @($Changes | Where-Object { $_ -and $_.BlueprintObjectId -match $script:GuidPattern -and $_.ResourceAppId -match $script:GuidPattern })
    if ($items.Count -eq 0) { return }
    $apps = Invoke-GraphBatch -Requests @($items | ForEach-Object { $_.BlueprintObjectId } | Get-Distinct | ForEach-Object { @{ id = $_; method = 'GET'; url = "/applications/$_`?`$select=id,appId" } }) -Activity 'Checking the blueprints in the log'
    $sps = Get-ServicePrincipalsByAppId -AppIds @($items | ForEach-Object { $_.ResourceAppId } | Get-Distinct) -Select 'appId,oauth2PermissionScopes' -Activity 'Checking the MCP servers in the log'
    foreach ($it in $items) {
        $a = $apps[$it.BlueprintObjectId]
        $app = if ($a -and $a.Status -eq 200) { $a.Body } else { $null }
        $sp = $sps[$it.ResourceAppId]
        $published = @($sp.oauth2PermissionScopes | ForEach-Object { [string]$_.value })
        $named = @(@((ConvertFrom-InheritPatternJson $it.SetPattern).Scopes) + @((ConvertFrom-InheritPatternJson $it.ExpectPattern).Scopes) | Where-Object { $_ })
        $why = if (-not $app -or [string]$app.'@odata.type' -notmatch 'agentIdentityBlueprint$' -or [string]$app.appId -ne $it.BlueprintAppId) { 'the application is not the agent identity blueprint logged' }
               elseif (-not $sp -or -not ([string]$sp.appId -eq $script:AgentToolsAppId -or $published -contains 'Tools.ListInvoke.All')) { 'the resource is not an MCP server' }
               elseif (-not (Test-OneMcpScope $it.Scope) -or $published -notcontains $it.Scope) { 'the server does not publish that scope' }
               elseif (@($named | Where-Object { $published -notcontains $_ }).Count) { 'an inheritance logged names a scope the server does not publish' }
        if ($why) { Write-Warning ("Undo leaves out {0} / {1} ({2}): {3}." -f $it.Agent, $it.Server, $it.Scope, $why); continue }
        $it
    }
}

# Print a plan by agent: one line per server and scope with the lever and what happens to the grant, then each reason once, then
# the notes. Fixed widths keep every column on a 120-column terminal.
function Show-McpPermissionPlan {
    param([object[]]$Plan)
    foreach ($grp in @($Plan | Group-Object Agent)) {
        Write-Host ("`n{0}" -f $grp.Name) -ForegroundColor Cyan
        $grp.Group | Format-Table -Wrap @{ n = 'server'; e = { $_.Server }; Width = 26 }, @{ n = 'scope'; e = { $_.Scope }; Width = 30 },
            @{ n = 'how'; e = { if ($_.ClientName) { '{0} ({1})' -f $_.Lever, $_.ClientName } else { $_.Lever } }; Width = 30 }, @{ n = 'result'; e = { $_.Effect }; Width = 30 } | Out-Host
        foreach ($w in @($grp.Group | ForEach-Object { $_.Why } | Get-Distinct)) { Write-Host "  $w" -ForegroundColor DarkGray }
    }
    foreach ($n in @(Get-McpPlanNotes $Plan)) { Write-Host $n -ForegroundColor Yellow }
}

# -BlockMcp and -UnblockMcp with -Via Permission: plan, show the plan, ask once, then change the grants, and block with Conditional
# Access where the plan falls back to it. AllowOnly is -BlockMcp All: every server the agent holds goes, except those in Except.
function Invoke-McpPermissionRun {
    param([object]$Report, [object[]]$Catalog, [object[]]$Targets, [string[]]$Servers, [string[]]$Except, [switch]$Grant, [switch]$AllowOnly,
          [switch]$GrantMissing, [switch]$IncludeSharedBlueprint, [switch]$FromBlueprintGrant, [ValidateSet('On', 'Report-only')][string]$BlockMode = 'On')
    $context = Get-McpPermissionContext -Report $Report -Catalog $Catalog -AgentIds @($Targets | ForEach-Object { [string]$_.id })
    $remove = @(); $add = @()
    $allow = @($Except | Where-Object { $_ } | ForEach-Object { ConvertTo-McpRequestKey $_ })
    if ($AllowOnly) {
        foreach ($t in @($Targets)) { $sel = Select-McpAllowOnlyRows -Report $Report -Package $t -AllowKeys $allow -GrantMissing:$GrantMissing; $remove += $sel.Remove; $add += $sel.Grant }
    } else {
        $rows = @(Resolve-McpBlockRows -Report $Report -Packages $Targets -Servers $Servers)
        if ($Grant) { $add = $rows } else { $remove = $rows }
    }
    $plan = @(New-McpPermissionPlan -Context $context -RemoveRows $remove -GrantRows $add -IncludeSharedBlueprint:$IncludeSharedBlueprint -KeepShared:($allow -contains 'agenttools') `
                  -FromBlueprintGrant:$FromBlueprintGrant -BlockMode $BlockMode)
    if ($plan.Count -eq 0) { Write-Host $(if ($AllowOnly) { 'Nothing to change: those agents hold no MCP permission outside the allowed servers.' } else { 'Nothing matches those agents and servers.' }) -ForegroundColor Yellow; return }
    Show-McpPermissionPlan -Plan $plan
    $ready = @($plan | Where-Object { $_.Change -ne 'None' })
    if ($ready.Count -eq 0) { Write-Host 'Nothing can be changed; the reasons are above.' -ForegroundColor Yellow; return }
    if (@($plan | Where-Object { $_.Shared -and $_.Change -in 'Block', 'None' }).Count) { Write-Host 'Add -IncludeSharedBlueprint to remove the permission from a shared blueprint''s grant instead, which takes it away from every agent named.' -ForegroundColor DarkGray }
    if (-not (Confirm-Batch -Count $ready.Count -Action $(if ($Grant) { 'grant MCP access for' } else { 'make the MCP permission changes for' }))) { Write-Host 'Cancelled.'; return }
    if (-not $WhatIfPreference) { foreach ($s in @(Get-McpPlanScopes $ready)) { if (-not (Test-GraphScope $s)) { Write-Host "Asking for $s..." -ForegroundColor DarkGray; Request-GraphScope $s } } }
    Invoke-McpPermissionChange -Changes $ready -PassThru
}

# ---------------------------------------------------------------------------------------------
# Revoke sessions: end the sessions of agents' user accounts. Entra invalidates their refresh tokens and tells the resources that
# support continuous access evaluation (Exchange, SharePoint, Teams, Microsoft Graph) to refuse the access tokens already issued,
# so a block or a Conditional Access change applies at once instead of when those tokens expire. Other resources accept an access
# token until it expires, about an hour. An agent identity's own tokens (the agent acting as itself) cannot be revoked; blocking
# the agent or disabling its identity stops new ones. Revoking cannot be undone and needs nothing undone: the agent signs in again.
# ---------------------------------------------------------------------------------------------

# The agent user accounts behind catalog agents: those of the agent's own identity, or of every identity made from a blueprint entry.
# Returns one target per package: { Agent; AgentId; Identities; AgentUsers }.
function Get-AgentSessionTargets {
    param([object[]]$Packages)
    $users = Get-AgentUserIdsByIdentity
    $bps = Get-McpBlueprintPackages -Packages $Packages
    foreach ($p in @($Packages)) {
        $ids = if ($p.agentIdentityId) { @([string]$p.agentIdentityId) } elseif ($bps[[string]$p.id]) { @($bps[[string]$p.id].Identities) } else { @() }
        [pscustomobject]@{
            Agent = [string]$p.displayName; AgentId = [string]$p.id; Identities = $ids
            AgentUsers = @($ids | ForEach-Object { $i = ([string]$_).ToLowerInvariant(); if ($users.ContainsKey($i)) { $users[$i] } } | Get-Distinct)
        }
    }
}

# Revoke the sessions of every agent user account of the targets, then read back when Entra now accepts sessions from.
function Invoke-AgentSessionRevoke {
    param([object[]]$Targets, [switch]$PassThru)
    $who = (Get-MgContext).Account
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $skip = 0; $fail = 0
    Write-Host ("`nRevoke the sessions of the agent user accounts of {0} agent(s):" -f @($Targets).Count) -ForegroundColor Cyan
    foreach ($t in @($Targets)) {
        $users = @($t.AgentUsers | Where-Object { $_ })
        if ($users.Count -eq 0) {
            $why = 'The agent has no agent user account. Its identity''s own tokens cannot be revoked; block the agent or disable its identity to stop new ones.'
            Write-Host ("  SKIP {0}: {1}" -f $t.Agent, $why) -ForegroundColor DarkGray
            $log.Add([pscustomobject]@{ Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'revokesessions'; DisplayName = $t.Agent; Id = $t.AgentId; AgentUserId = ''; Account = ''; ValidFrom = ''; Result = 'Skipped'; Error = $why })
            $skip++; continue
        }
        foreach ($u in $users) {
            $rec = [ordered]@{ Timestamp = (Get-LogTimestamp); Operator = $who; Action = 'revokesessions'; DisplayName = $t.Agent; Id = $t.AgentId; AgentUserId = $u; Account = ''; ValidFrom = ''; Result = ''; Error = '' }
            if (-not (Test-Proceed ("{0} (agent user {1})" -f $t.Agent, $u) 'Revoke sign-in sessions')) { $rec.Result = 'WhatIf' }
            else {
                try {
                    Invoke-Graph -Method POST -Uri "https://graph.microsoft.com/v1.0/users/$u/revokeSignInSessions" | Out-Null
                    try {
                        $back = Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/users/$u`?`$select=userPrincipalName,signInSessionsValidFromDateTime"
                        $rec.Account = [string]$back.userPrincipalName
                        $when = ConvertTo-EndpointTime $back.signInSessionsValidFromDateTime
                        if ($when) { $rec.ValidFrom = $when.ToString('o') }
                    } catch { Write-Verbose $_.Exception.Message }
                    Write-Host ("  OK   {0}: {1}" -f $t.Agent, $(if ($rec.Account) { $rec.Account } else { $u })) -ForegroundColor Green
                    $rec.Result = 'Done'; $ok++
                } catch {
                    $msg = $_.Exception.Message
                    if ($msg -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $msg += ' (this needs the User.RevokeSessions.All permission and an Entra role that can manage the account, such as Agent ID Administrator for agent user accounts)' }
                    Write-Host ("  FAIL {0} ({1}): {2}" -f $t.Agent, $u, $msg) -ForegroundColor Red
                    $rec.Result = 'Failed'; $rec.Error = $msg; $fail++
                }
            }
            $log.Add([pscustomobject]$rec)
        }
    }
    Write-Host ("Done: {0} account(s) revoked, {1} agent(s) skipped, {2} failed." -f $ok, $skip, $fail) -ForegroundColor Cyan
    if ($ok) { Write-Host 'Entra applies it within a few minutes. Exchange, SharePoint, Teams and Microsoft Graph then refuse the tokens already issued; other resources accept them until they expire, about an hour. The agent signs in again on its own, subject to any block now in place.' -ForegroundColor Yellow }
    Export-ActionLog -Records $log.ToArray()
    if ($PassThru) { $log.ToArray() }
}

# Revoke straight after a containment action. The revocation gets a log of its own beside -OutFile (name-revoke.csv), because
# -Undo needs the log of the action intact. Records are the action's log: block, confirm compromised (by package id), MCP block or
# a removed MCP permission (by agent id).
function Invoke-SessionRevokeAfter {
    param([object[]]$Records, [object[]]$Packages)
    $mcp = @(ConvertTo-McpRevokeTargets $Records)
    $blocked = @($mcp | ForEach-Object { [string]$_.AgentId })
    $ids = @($Records | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'block', 'confirmcompromised', 'revokemcpscope' } |
             ForEach-Object { if ($_.Action -eq 'revokemcpscope') { [string]$_.AgentId } else { [string]$_.Id } } | Get-Distinct | Where-Object { $blocked -notcontains $_ })
    $targets = @($mcp) + @(if ($ids.Count) { Get-AgentSessionTargets -Packages @($Packages | Where-Object { $ids -contains [string]$_.id }) })
    if ($targets.Count -eq 0) { Write-Host 'Nothing was changed, so no session was revoked.' -ForegroundColor DarkGray; return }
    $keep = $script:OutFile
    if ($keep) { $script:OutFile = Join-Path ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($keep))) ([IO.Path]::GetFileNameWithoutExtension($keep) + '-revoke' + [IO.Path]::GetExtension($keep)) }
    try { Invoke-AgentSessionRevoke -Targets $targets } finally { $script:OutFile = $keep }
}

# Targets for the agents of MCP block records that were applied, so their sessions can be revoked straight after.
function ConvertTo-McpRevokeTargets {
    param([object[]]$Records)
    @($Records | Where-Object { $_.Result -eq 'Done' -and $_.Action -eq 'blockmcp' -and $_.Mode -eq 'On' } | Group-Object AgentId | ForEach-Object {
        $g = @($_.Group)
        [pscustomobject]@{ Agent = $g[0].Agent; AgentId = $g[0].AgentId; Identities = @($g[0].IdentityId)
                           AgentUsers = @($g | ForEach-Object { ([string]$_.AgentUserIds).Split(';', [StringSplitOptions]::RemoveEmptyEntries) } | Get-Distinct) }
    })
}

# ---------------------------------------------------------------------------------------------
# Entra ID Protection for agents: confirm an agent identity as compromised, or dismiss its risk.
# Confirming sets the risk level to High; a Conditional Access policy that blocks high agent risk then enforces it.
# These calls exist on beta only.
# ---------------------------------------------------------------------------------------------
$script:RiskBase = 'https://graph.microsoft.com/beta/identityProtection/riskyAgents'

# Entra's current risk record per agent identity. An identity Entra has never flagged has no record (404): that is "none".
# An identity that cannot be read (for example without the Security roles) maps to $null.
function Get-AgentRiskStates {
    param([string[]]$IdentityIds)
    $states = @{}
    $ids = @($IdentityIds | Where-Object { $_ } | Get-Distinct)
    if ($ids.Count -eq 0) { return $states }
    $res = Invoke-GraphBatch -Version beta -Requests @($ids | ForEach-Object { @{ id = $_; method = 'GET'; url = "/identityProtection/riskyAgents/$_" } })
    foreach ($id in $ids) {
        $r = $res[$id]
        $states[$id] = if ($r -and $r.Status -eq 200) { [pscustomobject]@{ Level = [string]$r.Body.riskLevel; State = [string]$r.Body.riskState; Detail = [string]$r.Body.riskDetail; Modified = $r.Body.riskLastModifiedDateTime } }
                       elseif ($r -and $r.Status -eq 404) { [pscustomobject]@{ Level = 'none'; State = 'none'; Detail = ''; Modified = $null } }
                       else { $null }
    }
    $states
}

function Format-AgentRisk {
    param([object]$State)
    if (-not $State) { return 'unknown' }
    if ($State.State -in 'none', '') { return 'not flagged' }
    '{0} ({1})' -f $State.Level, $State.State
}

function Show-RiskPreview {
    param([object[]]$Packages, [hashtable]$States)
    $Packages | Select-Object @{ n = 'agent'; e = { $_.displayName } }, @{ n = 'platform'; e = { $_.platform } },
        @{ n = 'Entra risk now'; e = { Format-AgentRisk $States[[string]$_.agentIdentityId] } } | Format-Table -AutoSize | Out-Host
}

# What to know before dismissing: an identity Entra had flagged before it was confirmed loses that earlier risk too, and a
# confirmation Entra had not shown yet may still appear after the dismissal, so it needs another -DismissRisk later.
function Get-DismissNote {
    param([object[]]$Records)
    $notes = @()
    $was = @($Records | Where-Object { [string]$_.WasRiskState -eq 'atRisk' } | ForEach-Object { $_.DisplayName })
    if ($was.Count) { $notes += 'Already at risk in Entra before it was confirmed: {0}. Dismissing clears that earlier risk too.' -f ($was -join ', ') }
    $unseen = @($Records | Where-Object { [string]$_.Verified -eq 'False' } | ForEach-Object { $_.DisplayName })
    if ($unseen.Count) { $notes += 'Entra had not shown the confirmation yet for: {0}. If it appears later, dismiss it again.' -f ($unseen -join ', ') }
    $notes -join ' '
}
# Confirm each agent's Entra identity as compromised, or dismiss its risk. The state before is read first and logged; an
# identity already in the target state is skipped. Entra applies the change a minute or two after it accepts the request, so
# the new state is read back for up to -WaitSeconds. One that has not shown it by then is logged as accepted but not verified.
function Invoke-AgentRiskAction {
    param([object[]]$Packages, [ValidateSet('confirmCompromised', 'dismiss')][string]$Action = 'confirmCompromised',
          [ValidateRange(0, 900)][int]$WaitSeconds = 240, [switch]$PassThru)
    $targets = @($Packages | Where-Object { $_.agentIdentityId })
    if ($targets.Count -eq 0) { Write-Host 'Nothing to change.'; return }
    $who = (Get-MgContext).Account
    $confirm = $Action -eq 'confirmCompromised'
    $expected = if ($confirm) { 'confirmedCompromised' } else { 'dismissed' }
    Write-Host ("`n{0} {1} agent identit{2}:" -f $(if ($confirm) { 'Confirm as compromised' } else { 'Dismiss the risk of' }), $targets.Count, $(if ($targets.Count -eq 1) { 'y' } else { 'ies' })) -ForegroundColor Cyan
    $before = Get-AgentRiskStates @($targets | ForEach-Object { $_.agentIdentityId })
    $recs = New-Object 'System.Collections.Generic.List[object]'; $sent = New-Object 'System.Collections.Generic.List[object]'; $skip = 0; $fail = 0
    foreach ($p in $targets) {
        $idn = [string]$p.agentIdentityId
        $prev = $before[$idn]
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = $Action.ToLowerInvariant()
            Id = $p.id; DisplayName = $p.displayName; IdentityId = $idn
            WasRiskLevel = $(if ($prev) { $prev.Level } else { '' }); WasRiskState = $(if ($prev) { $prev.State } else { '' })
            NowRiskLevel = ''; NowRiskState = ''; Verified = ''; Result = ''; Error = ''
        }
        $already = if (-not $prev) { $false } elseif ($confirm) { $prev.State -eq 'confirmedCompromised' } else { $prev.State -notin 'atRisk', 'confirmedCompromised' }
        if ($already) {
            Write-Host ("  SKIP {0}  (Entra risk: {1})" -f $p.displayName, (Format-AgentRisk $prev)) -ForegroundColor DarkGray
            $rec.Result = 'Skipped'; $skip++
        }
        elseif (-not (Test-Proceed ("{0}: {1}" -f $p.displayName, $(if ($confirm) { 'confirm as compromised' } else { 'dismiss the risk' })) 'Change Entra risk')) { $rec.Result = 'WhatIf' }
        else {
            try {
                Invoke-Graph -Method POST -Uri "$script:RiskBase/$Action" -Body (@{ agentIds = @($idn) } | ConvertTo-Json -Compress) -ContentType 'application/json' | Out-Null
                $rec.Result = 'Done'; $rec.Verified = $false; $sent.Add($rec)
            } catch {
                $msg = $_.Exception.Message
                if ($msg -match 'Forbidden|Authorization|Unauthorized|403|Insufficient') { $msg += ' (this needs the Security Administrator role and the IdentityRiskyAgent.ReadWrite.All permission)' }
                Write-Host ("  FAIL {0}  -> {1}" -f $p.displayName, $msg) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $msg; $fail++
            }
        }
        $recs.Add($rec)
    }
    if ($sent.Count -gt 0 -and $WaitSeconds -gt 0) {
        Write-Host ("Entra applies this a minute or two after it accepts it. Checking for up to {0} seconds " -f $WaitSeconds) -ForegroundColor DarkGray -NoNewline
        $rounds = [math]::Ceiling($WaitSeconds / 10)
        for ($round = 0; $round -le $rounds; $round++) {
            $waiting = @($sent | Where-Object { -not $_.Verified })
            if ($waiting.Count -eq 0) { break }
            if ($round -gt 0) { Write-Host '.' -ForegroundColor DarkGray -NoNewline; Wait-Responsive 10 }
            $now = Get-AgentRiskStates @($waiting | ForEach-Object { $_.IdentityId })
            foreach ($rec in $waiting) {
                $s = $now[[string]$rec.IdentityId]
                if (-not $s) { continue }
                $rec.NowRiskLevel = $s.Level; $rec.NowRiskState = $s.State
                if ($s.State -eq $expected) { $rec.Verified = $true }
            }
        }
        Write-Host ''
    }
    $seen = 0
    foreach ($rec in $sent) {
        if ($rec.Verified) { $seen++; Write-Host ("  OK   {0}  ->  Entra risk: {1}" -f $rec.DisplayName, (Format-AgentRisk ([pscustomobject]@{ Level = $rec.NowRiskLevel; State = $rec.NowRiskState }))) -ForegroundColor Green }
        else { Write-Host ("  SENT {0}  accepted by Entra; the new state is not visible yet and can take a few minutes" -f $rec.DisplayName) -ForegroundColor Yellow }
    }
    Write-Host ("Done: {0} {1} ({2} seen in Entra), {3} already in that state, {4} failed." -f $sent.Count, $(if ($confirm) { 'confirmed' } else { 'dismissed' }), $seen, $skip, $fail) -ForegroundColor Cyan
    if ($sent.Count -gt $seen) { Write-Host 'Check the Risky agents report in Microsoft Entra in a few minutes to see the new state.' -ForegroundColor Yellow }
    $log = @($recs | ForEach-Object { [pscustomobject]$_ })
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# Undo for a confirmation: dismiss the risk of the identities a logged run confirmed. The API has no call back to the state before.
function Invoke-AgentRiskDismiss {
    param([object[]]$Records, [ValidateRange(0, 900)][int]$WaitSeconds = 240, [switch]$PassThru)
    $packages = @($Records | ForEach-Object { [pscustomobject]@{ id = $_.Id; displayName = $_.DisplayName; agentIdentityId = $_.IdentityId; platform = '' } })
    Invoke-AgentRiskAction -Packages $packages -Action dismiss -WaitSeconds $WaitSeconds -PassThru:$PassThru
}# ---------------------------------------------------------------------------------------------
# Policy file: declare rules once, review the plan, apply it. Conditions inside a rule combine
# with AND (or OR when "match": "any"). Without -Apply nothing is changed.
# ---------------------------------------------------------------------------------------------

# True when the policy's exclude list covers this package (by id, name, publisher or type).
function Test-PolicyExcluded {
    param([object]$Package, [object]$Exclude)
    if (-not $Exclude) { return $false }
    if (@($Exclude.ids) -contains $Package.id) { return $true }
    if (@($Exclude.names) -contains $Package.displayName) { return $true }
    if ($Package.publisher -and @($Exclude.publishers) -contains $Package.publisher) { return $true }
    if (@($Exclude.types) -contains $Package.type) { return $true }
    $false
}

# Evaluate every rule against the live tenant and return the plan (no changes made).
function Get-PolicyPlan {
    param([object]$PolicyDoc)
    $catalog = @(Get-Packages)
    $byId = @{}; foreach ($p in $catalog) { $byId[$p.id] = $p }
    $ownerReport = $null; $aiData = $null
    foreach ($rule in @($PolicyDoc.rules)) {
        if (-not $rule.when) { throw "Rule '$($rule.name)' has no conditions; a rule without 'when' would match everything." }
        $sets = @(); $proposals = @{}
        $w = $rule.when
        if ($w.stale) {
            $by = if ($w.stale.by) { [string]$w.stale.by } else { 'activity' }
            if ($by -eq 'activity' -and [int]$w.stale.days -ge 30 -and -not $w.stale.includeNeverSeen) {
                throw "Rule '$($rule.name)': activity staleness of 30+ days needs includeNeverSeen (telemetry is kept ~30 days)."
            }
            $sets += , @(Get-StalePackages -Days ([int]$w.stale.days) -By $by -IncludeNeverSeen:([bool]$w.stale.includeNeverSeen) -Packages $catalog | ForEach-Object { $_.id })
        }
        if ($w.risky) {
            $sev = if ($w.risky.minSeverity) { [string]$w.risky.minSeverity } else { 'Informational' }
            $src = if ($w.risky.source) { [string]$w.risky.source } else { 'Both' }
            $sets += , @(Get-RiskyPackages -Days 30 -MinAlerts ([Math]::Max(1, [int]$w.risky.minSignals)) -MinSeverity $sev -Source $src -Packages $catalog | ForEach-Object { $_.id })
        }
        if ($null -ne $w.blockedDays) {
            $sets += , @(Get-DeleteCandidates -MinDays ([int]$w.blockedDays) -Packages $catalog | ForEach-Object { $_.Id })
        }
        if ($w.ownerless) {
            if (-not $ownerReport) { $ownerReport = Get-OwnerReport -Packages $catalog }
            foreach ($i in $ownerReport.Items) { $proposals[$i.Id] = $i }
            $sets += , @($ownerReport.Items | ForEach-Object { $_.Id })
        }
        if ($w.state) {
            $wantBlocked = ([string]$w.state -eq 'blocked')
            $sets += , @($catalog | Where-Object { [bool]$_.isBlocked -eq $wantBlocked } | ForEach-Object { $_.id })
        }
        $evidence = @{}
        if ($w.aiActivity) {
            $days = if ($w.aiActivity.days) { [int]$w.aiActivity.days } else { 7 }
            $minHigh = if ($null -ne $w.aiActivity.minHigh) { [int]$w.aiActivity.minHigh } else { 1 }
            $minMedium = if ($null -ne $w.aiActivity.minMedium) { [int]$w.aiActivity.minMedium } else { 0 }
            if ($minHigh -lt 1 -and $minMedium -lt 1) { throw "Rule '$($rule.name)': aiActivity needs minHigh or minMedium of at least 1." }
            $wanted = @($w.aiActivity.signals | Where-Object { $_ })
            if (-not $aiData -or $aiData.Days -lt $days) {
                $aiData = Get-AiActivityData -Days $days -InfoTable (Get-AgentInfoTable) -Packages $catalog -OnWait { param($m) if ($m) { Write-Host "  $m" -ForegroundColor DarkGray } }
            }
            $cutoff = (Get-Date).AddDays(-$days)
            $hit = [System.Collections.Generic.List[string]]::new()
            foreach ($g in ($aiData.Activities | Where-Object { $_.TitleId -and $_.Time -ge $cutoff } | Group-Object TitleId)) {
                $pkg = $byId[$g.Name]
                if (-not $pkg) { continue }
                $rows = @($g.Group | Where-Object { $_.Risk -ne 'None' })
                if ($wanted.Count) { $rows = @($rows | Where-Object { $sig = "$($_.Signals)"; $wanted.Where({ $sig.Contains([string]$_, [StringComparison]::OrdinalIgnoreCase) }, 'First').Count -gt 0 }) }
                $high = @($rows | Where-Object { $_.Risk -eq 'High' }).Count; $med = @($rows | Where-Object { $_.Risk -eq 'Medium' }).Count
                if ($high -ge $minHigh -and $med -ge $minMedium) {
                    $hit.Add($pkg.id)
                    $top = (@($rows | ForEach-Object { $_.Signals -split '; ' } | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; ')
                    $evidence[$pkg.id] = '{0} high, {1} medium in {2} days: {3}' -f $high, $med, $days, $top
                }
            }
            $sets += , @($hit)
        }
        if ($sets.Count -eq 0) { throw "Rule '$($rule.name)' uses no recognised condition (stale, risky, aiActivity, blockedDays, ownerless, state)." }

        $ids = New-Object 'System.Collections.Generic.HashSet[string]'
        if ($rule.match -eq 'any') { foreach ($s in $sets) { foreach ($i in $s) { [void]$ids.Add([string]$i) } } }
        else {
            foreach ($i in $sets[0]) { [void]$ids.Add([string]$i) }
            for ($k = 1; $k -lt $sets.Count; $k++) {
                $other = New-Object 'System.Collections.Generic.HashSet[string]'
                foreach ($i in $sets[$k]) { [void]$other.Add([string]$i) }
                $ids.IntersectWith($other)
            }
        }
        $action = if ($rule.then.action) { ([string]$rule.then.action).ToLowerInvariant() } else { 'report' }
        if ($action -notin 'block', 'unblock', 'reassign', 'restrict', 'report') { throw "Rule '$($rule.name)': unknown action '$action'." }
        $restrict = $null
        if ($action -eq 'restrict') {
            $scope = ([string]$rule.then.availableTo).ToLowerInvariant()
            $to = switch ($scope) { 'some' { 'Some' } 'owner' { 'Some' } 'all' { 'All' } default { 'None' } }
            $ownerOnly = $scope -eq 'owner' -or [bool]$rule.then.ownerOnly
            if ($to -eq 'Some' -and -not $ownerOnly -and -not (@($rule.then.users | Where-Object { $_ }).Count + @($rule.then.groups | Where-Object { $_ }).Count)) {
                throw "Rule '$($rule.name)': restricting to some users needs users, groups or ownerOnly."
            }
            $restrict = @{ To = $to; OwnerOnly = $ownerOnly; Users = @($rule.then.users | Where-Object { $_ }); Groups = @($rule.then.groups | Where-Object { $_ }); IncludeDeployment = [bool]$rule.then.includeDeployment }
        }

        $matched = @($ids | ForEach-Object { $byId[$_] } | Where-Object { $_ -and -not (Test-PolicyExcluded $_ $PolicyDoc.exclude) })
        $actionable = switch ($action) {
            'block'    { @($matched | Where-Object { -not $_.isBlocked }) }
            'unblock'  { @($matched | Where-Object { $_.isBlocked }) }
            'reassign' { @($matched | Where-Object { $proposals.ContainsKey($_.id) -and $proposals[$_.id].State -eq 'Proposed' }) }
            'restrict' { $want = (ConvertTo-AccessTarget $restrict.To).Available; @($matched | Where-Object { $_.availableTo -ne $want -or $restrict.To -eq 'Some' }) }
            default    { @($matched) }
        }
        [pscustomobject]@{
            Rule = [string]$rule.name; Action = $action; DisableIdentity = [bool]$rule.then.disableIdentity
            Matched = $matched; Actionable = $actionable; Proposals = $proposals; Evidence = $evidence; Restrict = $restrict
        }
    }
}

# Show the plan, then apply it when asked. One confirmation covers the whole plan.
function Invoke-PolicyPlan {
    param([object[]]$Plan, [switch]$Apply)
    Write-Host ''
    $Plan | Select-Object Rule, Action, @{ n = 'matched'; e = { $_.Matched.Count } }, @{ n = 'would change'; e = { $_.Actionable.Count } } | Format-Table -AutoSize | Out-Host
    foreach ($step in $Plan) {
        if ($step.Matched.Count -gt 0) {
            Write-Host ("Rule '{0}' ({1}):" -f $step.Rule, $step.Action) -ForegroundColor Cyan
            $ev = $step.Evidence
            $step.Matched | Select-Object displayName, id, isBlocked, type, @{ n = 'availableTo'; e = { Get-AccessLabel $_.availableTo } }, @{ n = 'evidence'; e = { $ev[$_.id] } } | Format-Table -AutoSize -Wrap | Out-Host
        }
    }
    $total = ($Plan | Where-Object { $_.Action -ne 'report' } | ForEach-Object { $_.Actionable.Count } | Measure-Object -Sum).Sum
    if (-not $Apply) { Write-Host ("Plan only: {0} change(s) pending. Add -Apply to run it." -f [int]$total) -ForegroundColor Yellow; return }
    if (-not $total) { Write-Host 'Nothing to change.'; return }
    if (-not (Confirm-Batch -Count $total -Action 'apply')) { Write-Host 'Cancelled.'; return }
    $identityBefore = $script:DisableIdentity
    foreach ($step in $Plan) {
        if ($step.Action -eq 'report' -or $step.Actionable.Count -eq 0) { continue }
        Write-Host ("`nApplying rule '{0}'" -f $step.Rule) -ForegroundColor Cyan
        if ($step.Action -in 'block', 'unblock') {
            $script:DisableIdentity = $step.DisableIdentity
            Invoke-PackageAction -Packages $step.Actionable -Action $step.Action
        } elseif ($step.Action -eq 'restrict') {
            $r = $step.Restrict
            $entities = if ($r.To -eq 'Some' -and -not $r.OwnerOnly) { @(Resolve-AccessEntities -Users $r.Users -Groups $r.Groups) } else { @() }
            Invoke-AvailabilityChange -Packages $step.Actionable -To $r.To -Entities $entities -OwnerOnly:$r.OwnerOnly -IncludeDeployment:$r.IncludeDeployment
        } else {
            $items = @($step.Actionable | ForEach-Object { $s = $step.Proposals[$_.id]
                [pscustomobject]@{ Id = $_.id; DisplayName = $_.displayName; CurrentOwnerId = $_.ownerId; NewOwnerId = $s.ProposedId; NewOwnerUpn = $s.Proposed; Source = $s.Source } })
            Invoke-OwnerReassign -Items $items
        }
    }
    $script:DisableIdentity = $identityBefore
}

# ---------------------------------------------------------------------------------------------
# Snapshots: record the inventory, and report what changed since an earlier snapshot.
# ---------------------------------------------------------------------------------------------
function Save-Snapshot {
    param([string]$Path, [object[]]$Packages)
    $items = $Packages | Select-Object id, displayName, type, platform, publisher, ownerId, isBlocked, version, lastModifiedDateTime, agentIdentityId
    [pscustomobject]@{ takenAt = (Get-LogTimestamp); count = @($items).Count; items = @($items) } |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Path -Encoding utf8
}

function Compare-Snapshot {
    param([object]$Old, [object[]]$Current)
    $oldById = @{}; foreach ($o in @($Old.items)) { $oldById[[string]$o.id] = $o }
    $curById = @{}; foreach ($c in $Current) { $curById[[string]$c.id] = $c }
    $out = @()
    foreach ($c in $Current) {
        $o = $oldById[[string]$c.id]
        if (-not $o) { $out += [pscustomobject]@{ Change = 'New'; Agent = $c.displayName; Id = $c.id; Detail = "$($c.type), $($c.platform)" }; continue }
        if ([bool]$o.isBlocked -ne [bool]$c.isBlocked) { $out += [pscustomobject]@{ Change = $(if ($c.isBlocked) { 'Blocked' } else { 'Unblocked' }); Agent = $c.displayName; Id = $c.id; Detail = '' } }
        if ([string]$o.ownerId -ne [string]$c.ownerId) { $out += [pscustomobject]@{ Change = 'Owner changed'; Agent = $c.displayName; Id = $c.id; Detail = "$($o.ownerId) -> $($c.ownerId)" } }
        if ([string]$o.version -ne [string]$c.version) { $out += [pscustomobject]@{ Change = 'Version changed'; Agent = $c.displayName; Id = $c.id; Detail = "$($o.version) -> $($c.version)" } }
    }
    foreach ($o in @($Old.items)) {
        if (-not $curById.ContainsKey([string]$o.id)) { $out += [pscustomobject]@{ Change = 'Removed'; Agent = $o.displayName; Id = $o.id; Detail = "$($o.type)" } }
    }
    $out
}

# ---------------------------------------------------------------------------------------------
# Agent detail: one model that joins the catalog record, Defender's AgentsInfo and Entra, used by
# -Detail, -Inventory and the console's details window.
# ---------------------------------------------------------------------------------------------
$script:ResourceCache = @{}

# Hunting results arrive as arrays, JSON text, or single objects; normalise to a list of objects.
function ConvertTo-ObjectList {
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [string]) {
        $s = $Value.Trim()
        if (-not $s -or $s -eq 'null') { return @() }
        if ($s.StartsWith('[') -or $s.StartsWith('{')) { try { return @(ConvertFrom-Json $s) } catch { return @($s) } }
        return @($s)
    }
    # Each array element can itself be a JSON document held as text.
    foreach ($item in @($Value)) {
        $head = if ($item -is [string]) { $item.TrimStart() } else { '' }
        if ($head.StartsWith('{') -or $head.StartsWith('[')) { try { ConvertFrom-Json $item } catch { $item } }
        else { $item }
    }
}

# Items as an array with no nulls. (In PowerShell, @($null).Count is 1: agents with no Defender record must count as zero tools.)
function Get-ItemList {
    param($Items)
    @(@($Items) | Where-Object { $null -ne $_ })
}

# A short text for a list of tools, servers or data sources: their names, one per entry.
function Get-NameText {
    param($Items)
    $names = foreach ($i in (ConvertTo-ObjectList $Items)) {
        if ($i -is [string]) { $i }
        elseif ($i.name) { [string]$i.name }
        elseif ($i.Name) { [string]$i.Name }
        elseif ($i.PSObject.Properties.Name -contains 'Name') { }   # an entry whose name could not be read
        else { ($i | ConvertTo-Json -Compress -Depth 2) }
    }
    (@($names | Where-Object { $_ }) -join '; ')
}

function Get-TypeLabel {
    param([string]$Type)
    switch ($Type) { 'firstParty' { 'Microsoft' } 'thirdParty' { 'Partner or store app' } 'lob' { 'Org-published' } 'shared' { 'Shared by a creator' } default { $Type } }
}

# One entry per declared tool or server: the names that could be read, padded with unnamed entries up to the exact count.
function New-NamedEntries {
    param($Names, $Count)
    $named = @(Get-ItemList $Names | ForEach-Object { [pscustomobject]@{ Name = [string]$_ } })
    $total = [Math]::Max($named.Count, [int]$Count)
    if ($named.Count -lt $total) { $named += @(1..($total - $named.Count) | ForEach-Object { [pscustomobject]@{ Name = '' } }) }
    $named
}

# Defender's per-agent records, keyed by catalog id.
#   - With -TitleId: the full record of one agent (tool types, authentication, descriptions, instructions).
#   - Without it: a lean read of every agent (tool and MCP server names, counts, channels, sharing counts), split into
#     chunks of about 2,500 agents so a very large tenant never hits the hunting API's row, size or time limits.
function Get-AgentInfoTable {
    param([string]$TitleId, [int]$ChunkSize = 2500)
    $table = @{}
    if ($TitleId) {
        $kql = 'AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | extend r = todynamic(RawAgentInfo) ' +
               "| where tolower(tostring(r.titleId)) == $(ConvertTo-KqlList @($TitleId.ToLowerInvariant()))" +
               ' | project TitleId = tolower(tostring(r.titleId)), Name, Platform, Channels, Model, PublishedStatus, LifecycleStatus,' +
               ' EntraAgentID = tostring(EntraAgentID), EntraBlueprintID = tostring(EntraBlueprintID), Owners, SharedWith, DeclaredTools, McpServers,' +
               ' AgentGuid = tostring(AgentId), SourceAgentId = tostring(SourceAgentId), ObservabilityId = tostring(ObservabilityID), BotId = tostring(r.botId),' +
               ' DeclaredDataSources, Capabilities, ConnectedAgents, Endpoints, Triggers, Instructions = substring(tostring(Instructions), 0, 1500)'
        $rows = Invoke-HuntingQuery -Query $kql -Hint 'Detail columns need Defender Advanced Hunting (ThreatHunting.Read.All).'
        foreach ($row in $rows) {
            if (-not $row.TitleId) { continue }
            $shared = @(ConvertTo-ObjectList $row.SharedWith | ForEach-Object { "$_" } | Where-Object { $_ })
            $table[[string]$row.TitleId] = [pscustomobject]@{
                Platform = $row.Platform; BlueprintId = [string]$row.EntraBlueprintID; Model = $row.Model; PublishedStatus = $row.PublishedStatus; LifecycleStatus = $row.LifecycleStatus
                Channels = @(ConvertTo-ObjectList $row.Channels | ForEach-Object { "$_".Split(' ') } | Where-Object { $_ })
                Tools = @(ConvertTo-ObjectList $row.DeclaredTools | ForEach-Object {
                    [pscustomobject]@{ Name = $_.name; Type = $_.type; Authentication = $_.authenticationUsed.type; Approval = $_.approvalModeKind; Connection = $_.connectionName; Description = $_.description } })
                McpServers = @(ConvertTo-ObjectList $row.McpServers | ForEach-Object {
                    [pscustomobject]@{ Name = $_.name; Type = $_.type; Authentication = $_.authenticationUsed.type; Approval = $_.approvalModeKind; Connection = $_.connectionName; Description = $_.description } })
                DataSources = @(ConvertTo-ObjectList $row.DeclaredDataSources | ForEach-Object { "$_" } | Where-Object { $_ })
                Capabilities = @(ConvertTo-ObjectList $row.Capabilities | ForEach-Object { "$_" } | Where-Object { $_ })
                ConnectedAgents = @(ConvertTo-ObjectList $row.ConnectedAgents | ForEach-Object { "$_" } | Where-Object { $_ })
                SharedWith = $shared; SharedCount = $shared.Count
                Owners = @(ConvertTo-ObjectList $row.Owners | ForEach-Object { "$_" } | Where-Object { $_ })
                Endpoints = @(ConvertTo-ObjectList $row.Endpoints | ForEach-Object { if ($_.endpointUrl) { "$($_.endpointType): $($_.endpointUrl)" } else { "$_" } })
                Triggers = @(ConvertTo-ObjectList $row.Triggers | ForEach-Object { "$_" } | Where-Object { $_ })
                Instructions = [string]$row.Instructions
                AgentKeys = @($row.AgentGuid, $row.SourceAgentId, $row.ObservabilityId, $row.EntraAgentId, $row.EntraAgentID, $row.BotId | Where-Object { $_ })
            }
        }
        return $table
    }

    $count = [int]@(Invoke-HuntingQuery -Query 'AgentsInfo | summarize n = dcount(AgentId)' -Hint 'Agent records need Defender Advanced Hunting (ThreatHunting.Read.All).')[0].n
    $chunks = [Math]::Max(1, [int][Math]::Ceiling($count / [double]$ChunkSize))
    for ($k = 0; $k -lt $chunks; $k++) {
        $slice = if ($chunks -gt 1) { "| where hash(tostring(AgentId), $chunks) == $k" } else { '' }
        $kql = 'AgentsInfo | summarize arg_max(Timestamp, *) by AgentId ' + $slice + ' | extend r = todynamic(RawAgentInfo)' +
               ' | project TitleId = tolower(tostring(r.titleId)), Platform, Channels, Model, PublishedStatus, LifecycleStatus,' +
               ' EntraBlueprintID = tostring(EntraBlueprintID),' +
               ' AgentGuid = tostring(AgentId), SourceAgentId = tostring(SourceAgentId), ObservabilityId = tostring(ObservabilityID), EntraAgentId = tostring(EntraAgentID), BotId = tostring(r.botId),' +
               ' ToolCount = array_length(todynamic(DeclaredTools)), McpCount = array_length(todynamic(McpServers)),' +
               ' ToolNames = extract_all(@''\\?"name\\?":\\?"([^"\\]*)'', tostring(DeclaredTools)), McpNames = extract_all(@''\\?"name\\?":\\?"([^"\\]*)'', tostring(McpServers)),' +
               ' DeclaredDataSources, Capabilities, SharedCount = array_length(todynamic(SharedWith))'
        if ($chunks -gt 1) { Write-Progress -Activity 'Reading Defender agent records' -Status ("part {0} of {1}" -f ($k + 1), $chunks) -PercentComplete (100 * $k / $chunks) }
        foreach ($row in (Invoke-HuntingQuery -Query $kql -Hint 'Agent records need Defender Advanced Hunting (ThreatHunting.Read.All).')) {
            if (-not $row.TitleId) { continue }
            $table[[string]$row.TitleId] = [pscustomobject]@{
                Platform = $row.Platform; BlueprintId = [string]$row.EntraBlueprintID; Model = $row.Model; PublishedStatus = $row.PublishedStatus; LifecycleStatus = $row.LifecycleStatus
                Channels = @(ConvertTo-ObjectList $row.Channels | ForEach-Object { "$_".Split(' ') } | Where-Object { $_ })
                Tools = @(New-NamedEntries -Names $row.ToolNames -Count $row.ToolCount)
                McpServers = @(New-NamedEntries -Names $row.McpNames -Count $row.McpCount)
                DataSources = @(ConvertTo-ObjectList $row.DeclaredDataSources | ForEach-Object { "$_" } | Where-Object { $_ })
                Capabilities = @(ConvertTo-ObjectList $row.Capabilities | ForEach-Object { "$_" } | Where-Object { $_ })
                ConnectedAgents = @(); SharedWith = @(); SharedCount = [int]$row.SharedCount; Owners = @(); Endpoints = @(); Triggers = @(); Instructions = ''
                AgentKeys = @($row.AgentGuid, $row.SourceAgentId, $row.ObservabilityId, $row.EntraAgentId, $row.EntraAgentID, $row.BotId | Where-Object { $_ })
            }
        }
    }
    if ($chunks -gt 1) { Write-Progress -Activity 'Reading Defender agent records' -Completed }
    $table
}

# Display name and application roles of a resource service principal, cached for the run.
function Get-ResourceInfo {
    param([string]$ResourceId)
    if ($script:ResourceCache.ContainsKey($ResourceId)) { return $script:ResourceCache[$ResourceId] }
    try {
        $sp = Invoke-Graph -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$ResourceId`?`$select=id,displayName,appRoles"
        $roles = @{}; foreach ($r in @($sp.appRoles)) { $roles[[string]$r.id] = [string]$r.value }
        $info = [pscustomobject]@{ Name = $sp.displayName; Roles = $roles }
    } catch { $info = [pscustomobject]@{ Name = $ResourceId; Roles = @{} } }
    $script:ResourceCache[$ResourceId] = $info
    $info
}

# Turn grant and role-assignment responses into permission rows (resource name resolved from the cache).
function ConvertTo-PermissionRows {
    param($Grants, $Roles, [string]$Source)
    foreach ($grant in (Get-ItemList $Grants)) {
        $res = Get-ResourceInfo $grant.resourceId
        foreach ($s in ([string]$grant.scope).Split(' ', [StringSplitOptions]::RemoveEmptyEntries)) {
            [pscustomobject]@{ Source = $Source; Kind = 'Delegated'; Resource = $res.Name; Permission = $s; Consent = $grant.consentType }
        }
    }
    foreach ($ra in (Get-ItemList $Roles)) {
        $res = Get-ResourceInfo $ra.resourceId
        $name = if ($res.Roles.ContainsKey([string]$ra.appRoleId)) { $res.Roles[[string]$ra.appRoleId] } else { [string]$ra.appRoleId }
        [pscustomobject]@{ Source = $Source; Kind = 'Application'; Resource = $res.Name; Permission = $name; Consent = 'Admin' }
    }
}

# Resource service principals (name and application roles) for many ids in a few calls.
function Initialize-ResourceCache {
    param([string[]]$Ids)
    $need = @($Ids | Where-Object { $_ } | Get-Distinct | Where-Object { -not $script:ResourceCache.ContainsKey($_) })
    if ($need.Count -eq 0) { return }
    $reqs = @($need | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_`?`$select=id,displayName,appRoles" } })
    $res = Invoke-GraphBatch -Requests $reqs -Activity 'Reading permission resources'
    foreach ($id in $need) {
        $r = $res[$id]
        if ($r -and $r.Status -eq 200) {
            $roles = @{}; foreach ($x in @($r.Body.appRoles)) { $roles[[string]$x.id] = [string]$x.value }
            $script:ResourceCache[$id] = [pscustomobject]@{ Name = $r.Body.displayName; Roles = $roles }
        }
    }
}

# Permissions of many agents at once. Items are { Key; ServicePrincipalId; BlueprintAppId }. Returns Key -> permission rows
# (the identity's own plus those inherited from its blueprint). Costs a handful of batched calls, not two per agent.
# Blueprint lookups are cached per run.
$script:BlueprintPermCache = @{}
function Get-PermissionsBulk {
    param([object[]]$Items)
    $out = @{}
    $Items = @($Items | Where-Object { $_ -and $_.ServicePrincipalId -match $script:GuidPattern })
    if ($Items.Count -eq 0) { return $out }

    $bpApps = @($Items | ForEach-Object { $_.BlueprintAppId } | Where-Object { $_ -match $script:GuidPattern } | Get-Distinct | Where-Object { -not $script:BlueprintPermCache.ContainsKey($_) })
    $bpSp = @{}
    $principals = Get-ServicePrincipalsByAppId -AppIds $bpApps -Activity 'Reading agent blueprints'
    foreach ($a in $bpApps) {
        if ($principals.ContainsKey($a)) { $bpSp[$a] = [string]$principals[$a].id } else { $script:BlueprintPermCache[$a] = @() }
    }

    # grants and role assignments for every identity and blueprint, two requests each
    $sps = @(@($Items | ForEach-Object { $_.ServicePrincipalId }) + @($bpSp.Values) | Get-Distinct)
    $reqs = @($sps | ForEach-Object { @{ id = "g:$_"; method = 'GET'; url = "/oauth2PermissionGrants?`$filter=clientId eq '$_'" }; @{ id = "r:$_"; method = 'GET'; url = "/servicePrincipals/$_/appRoleAssignments?`$top=100" } })
    $res = Invoke-GraphBatch -Requests $reqs -Activity 'Reading agent permissions'
    $grants = @{}; $roles = @{}
    foreach ($sp in $sps) {
        $grants[$sp] = if ($res["g:$sp"] -and $res["g:$sp"].Status -eq 200) { ,@(Get-ItemList $res["g:$sp"].Body.value) } else { ,@() }
        $roles[$sp]  = if ($res["r:$sp"] -and $res["r:$sp"].Status -eq 200) { ,@(Get-ItemList $res["r:$sp"].Body.value) } else { ,@() }
    }
    Initialize-ResourceCache -Ids @(@($grants.Values + $roles.Values) | ForEach-Object { $_ } | ForEach-Object { $_.resourceId })

    foreach ($a in $bpSp.Keys) { $script:BlueprintPermCache[$a] = @(ConvertTo-PermissionRows -Grants $grants[$bpSp[$a]] -Roles $roles[$bpSp[$a]] -Source 'Blueprint (inherited)') }
    foreach ($item in $Items) {
        $own = @(ConvertTo-PermissionRows -Grants $grants[$item.ServicePrincipalId] -Roles $roles[$item.ServicePrincipalId] -Source 'Agent identity')
        $inherited = if ($item.BlueprintAppId -and $script:BlueprintPermCache.ContainsKey($item.BlueprintAppId)) { @($script:BlueprintPermCache[$item.BlueprintAppId]) } else { @() }
        $out[[string]$item.Key] = @($own + $inherited)
    }
    $out
}

# Catalog detail records (usage, availability, sharing) for many packages in a few calls. Returns id -> record.
function Get-PackageDetailMap {
    param([string[]]$Ids)
    $map = @{}
    $ids = @($Ids | Where-Object { $_ } | Get-Distinct)
    if ($ids.Count -eq 0) { return $map }
    # The package service sustains roughly 1.5 to 2 requests per second (bursts of ~40); faster than that it answers 424.
    $res = Invoke-GraphBatch -Requests @($ids | ForEach-Object { @{ id = $_; method = 'GET'; url = "/copilot/admin/catalog/packages/$_" } }) -Version beta -Activity 'Reading agent details' -ChunkSize 10 -PaceSeconds 0.5
    foreach ($id in $ids) { if ($res[$id] -and $res[$id].Status -eq 200) { $map[$id] = $res[$id].Body } }
    $map
}

# accountEnabled of many agent identities in a few calls. Returns identity id -> $true / $false ($null when unreadable).
function Get-AgentIdentityStateMap {
    param([string[]]$AgentIdentityIds)
    $map = @{}
    $ids = @($AgentIdentityIds | Where-Object { $_ } | Get-Distinct)
    if ($ids.Count -eq 0) { return $map }
    $res = Invoke-GraphBatch -Requests @($ids | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_/microsoft.graph.agentIdentity?`$select=id,accountEnabled" } }) -Version beta
    foreach ($id in $ids) { $map[$id] = if ($res[$id] -and $res[$id].Status -eq 200) { [bool]$res[$id].Body.accountEnabled } else { $null } }
    $map
}

# The full picture of one agent. Entra lookups run only when the agent has an identity.
function Get-AgentDetail {
    param([object]$Package)
    $d = ConvertTo-CatalogPackage (Invoke-Graph -Uri "$Base/$($Package.id)")
    $info = (Get-AgentInfoTable -TitleId $Package.id)[$Package.id.ToLowerInvariant()]
    $owner = Get-UserInfo $d.ownerId
    $identity = $null; $perms = @(); $owners = @(); $sponsors = @()
    if ($d.agentIdentityId) {
        try { $identity = Invoke-Graph -Uri "https://graph.microsoft.com/beta/servicePrincipals/$($d.agentIdentityId)/microsoft.graph.agentIdentity?`$select=id,displayName,accountEnabled,agentIdentityBlueprintId,createdDateTime" } catch { Write-Verbose $_.Exception.Message }
        $owners = @(Get-IdentityOwners $d.agentIdentityId | ForEach-Object { $_.Upn })
        try { $sp = Invoke-Graph -Uri "https://graph.microsoft.com/beta/servicePrincipals/$($d.agentIdentityId)/microsoft.graph.agentIdentity/sponsors?`$select=id"; $sponsors = @($sp.value | ForEach-Object { (Get-UserInfo $_.id).Upn }) } catch { Write-Verbose $_.Exception.Message }
        $item = [pscustomobject]@{ Key = 'agent'; ServicePrincipalId = $d.agentIdentityId; BlueprintAppId = $(if ($identity) { $identity.agentIdentityBlueprintId }) }
        try { $perms = @(Get-ItemList (Get-PermissionsBulk -Items @($item))['agent']) } catch { Write-Verbose $_.Exception.Message }
    }
    $count = { param($x) @(Get-ItemList $x).Count }
    $riskEntry = try { Get-AgentRisk $Package } catch { $null }
    $riskInfo = [ordered]@{}
    if ($riskEntry) {
        $riskInfo['Severity'] = $riskEntry.Severity; $riskInfo['Alerts (30 days)'] = $riskEntry.AlertCount; $riskInfo['Detections (30 days)'] = $riskEntry.DetectionCount
        $riskInfo['Last signal'] = $(if ($riskEntry.LastAlert) { $riskEntry.LastAlert.ToString('yyyy-MM-dd') })
        $n = 0; foreach ($s in ([string]$riskEntry.Reasons -split '; ')) { if ($s) { $n++; $riskInfo["Signal $n"] = $s } }
    } else { $riskInfo['Security signals (30 days)'] = 'none found' }
    try {
        $id = ([string]$Package.id).ToLowerInvariant()
        $mine = @(Get-RiskIndicatorRows -Packages @($Package) -Nodes @(Get-AgentRiskIndicators | Where-Object { $_.TitleIds -contains $id }))
        $riskInfo['Risk indicators (Defender)'] = if (-not $mine.Count) { 'not assessed' } elseif ($mine[0].Indicators.Count) { $mine[0].Indicators -join '; ' } else { 'none' }
        foreach ($k in @($mine | ForEach-Object { $_.Keys })) { if ($script:RiskIndicatorNotes.ContainsKey($k)) { $riskInfo['  ' + (Get-RiskIndicatorLabel -Key $k)] = $script:RiskIndicatorNotes[$k] } }
    } catch { $riskInfo['Risk indicators (Defender)'] = 'could not be read: ' + $_.Exception.Message }
    $field = 'Entra risk detections (90 days)'
    if (-not $d.agentIdentityId) { $riskInfo[$field] = 'none: the agent has no Entra agent identity' }
    elseif (-not (Test-GraphScope 'IdentityRiskEvent.Read.All')) { $riskInfo[$field] = 'needs the IdentityRiskEvent.Read.All permission: run -SignIn once' }
    else {
        try {
            $users = try { Get-AgentUserIdsByIdentity } catch { @{} }
            $me = [pscustomobject]@{ id = [string]$Package.id; displayName = [string]$d.displayName; agentIdentityId = [string]$d.agentIdentityId }
            $found = @(Add-RiskDetectionRows -Rows @() -Packages @($me) -Detections @(Get-AgentRiskDetections) -UsersByIdentity $users | Where-Object { $_.Ids -contains $me.id } | ForEach-Object { $_.Detections })
            $riskInfo[$field] = if ($found.Count) { Format-RiskDetections $found } else { 'none' }
            foreach ($t in @($found | ForEach-Object { $_.Type } | Get-Distinct)) { if ($script:AgentRiskDetectionTypes.ContainsKey($t)) { $riskInfo['  ' + (Get-RiskDetectionLabel $t)] = $script:AgentRiskDetectionTypes[$t][1] } }
        } catch { $riskInfo[$field] = 'could not be read: ' + $_.Exception.Message }
    }
    [pscustomobject]@{
        Id = $d.id; Name = $d.displayName
        Overview = [ordered]@{
            Name = $d.displayName; 'Catalog id' = $d.id; Kind = Get-TypeLabel $d.type; Platform = (Get-PlatformLabel $d $info)
            Publisher = $d.publisher; Version = $d.version; Status = $(if ($d.isBlocked) { 'Blocked' } else { 'Active' })
            Published = $info.PublishedStatus; Lifecycle = $info.LifecycleStatus; Model = $info.Model
            Created = $(if ($d.createdDateTime) { ([datetimeoffset]$d.createdDateTime).ToString('yyyy-MM-dd') }); Modified = $(if ($d.lastModifiedDateTime) { ([datetimeoffset]$d.lastModifiedDateTime).ToString('yyyy-MM-dd') })
            Description = $(if ($d.longDescription) { $d.longDescription } else { $d.shortDescription }); Categories = (@($d.categories) -join ', ')
        }
        Sharing = [ordered]@{
            'Who can use it' = $d.availableTo; 'Deployed to' = $d.deployedTo
            'Allowed users and groups' = (& $count $d.allowedUsersAndGroups); 'Users and groups it can be installed by' = (& $count $d.acquireUsersAndGroups)
            'Shared with (catalog)' = (& $count $d.sharedWithUsersAndGroups); 'Shared with (agent record)' = $(if ($info) { [int]$info.SharedCount } else { 0 })
            Channels = $(if ($info) { $info.Channels -join ', ' } else { '' })
        }
        Tools = @(Get-ItemList $info.Tools); McpServers = @(Get-ItemList $info.McpServers)
        DataSources = @(Get-ItemList $info.DataSources); Capabilities = @(Get-ItemList $info.Capabilities); ConnectedAgents = @(Get-ItemList $info.ConnectedAgents); Endpoints = @(Get-ItemList $info.Endpoints)
        Permissions = @($perms)
        Identity = [ordered]@{
            Owner = $(if ($owner.Exists) { $owner.Upn } elseif ($d.ownerId) { '(account no longer exists)' } else { '(none)' })
            'Owners recorded on the agent' = $(if ($info) { $info.Owners -join ', ' } else { '' })
            'Agent identity' = $d.agentIdentityId; 'Identity enabled' = $(if ($identity) { $identity.accountEnabled } else { '' })
            'Blueprint id' = $(if ($identity) { $identity.agentIdentityBlueprintId } else { '' })
            'Identity owners' = ($owners -join ', '); Sponsors = ($sponsors -join ', ')
        }
        Usage = [ordered]@{
            'Active users' = $d.activeUsers; Sessions = $d.totalSessions; 'Last used' = $(if ($d.lastUsedDateTime) { ([datetimeoffset]$d.lastUsedDateTime).ToString('yyyy-MM-dd') } else { 'never' })
            'Exception rate' = $d.exceptionRate; 'Run time (hours)' = $d.totalRunTimeInHours
        }
        Risk = $riskInfo
        Instructions = $(if ($info) { $info.Instructions } else { '' })
    }
}

# Hunting results that do not depend on a threshold are cached for ten minutes, keyed by the inputs of the query, so the
# details window, every threshold of a console filter and every rule of a policy share one run.
$script:HuntingCache = @{}
function Get-HuntingCached {
    param([string]$Key, [scriptblock]$Read)
    $hit = $script:HuntingCache[$Key]
    if (-not $hit -or ((Get-Date) - $hit.At).TotalMinutes -gt 10) {
        $hit = @{ Value = (& $Read); At = Get-Date }
        $script:HuntingCache[$Key] = $hit
    }
    $hit.Value
}

function Get-RiskCached {
    param([int]$Days = 30, [ValidateSet('Both', 'Alerts', 'Detections')][string]$Source = 'Both')
    Get-HuntingCached "risky|$Days|$Source" { Get-RiskyIndex -Days $Days -Source $Source }
}

# The risk entry for one package (severity, alert and detection counts, reasons), or $null when it has none.
function Get-AgentRisk {
    param([object]$Package)
    Get-PackageRisk -Package $Package -Index (Get-RiskCached)
}

# The risk entry for one package from an index keyed by agent id. An agent's signals can sit under more than one of its ids
# (a Prompt Shield detection matched by name under the catalog id, its alerts under the id on the alert), so every entry
# found under its ids counts, each once.
function Get-PackageRisk {
    param([object]$Package, [hashtable]$Index)
    $found = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[object]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
    foreach ($k in (Get-PackageKeys $Package)) { $e = $Index[$k]; if ($e -and $seen.Add($e)) { $found.Add($e) } }
    if ($found.Count -le 1) { return $(if ($found.Count) { $found[0] } else { $null }) }
    $set = { param([string]$Name) (@($found | ForEach-Object { ([string]$_.$Name) -split '; ' } | Where-Object { $_ } | Select-Object -Unique) -join '; ') }
    [pscustomobject]@{
        AlertCount     = [int]($found | Measure-Object AlertCount -Sum).Sum
        DetectionCount = [int]($found | Measure-Object DetectionCount -Sum).Sum
        Severity       = ($found | Sort-Object { Get-SevRank $_.Severity } -Descending | Select-Object -First 1).Severity
        LastAlert      = ($found | Where-Object LastAlert | Sort-Object LastAlert -Descending | Select-Object -First 1).LastAlert
        Reasons        = (& $set 'Reasons')
        Categories     = (& $set 'Categories')
    }
}

# Defender's posture risk indicators: the conditions behind the risk level on its AI agents page, such as weak instructions, an
# active threat or privileged access. Security Exposure Management keeps them as flags on each agent's node in the exposure graph,
# with the registry id that ties the node to its catalog entry. The risk level itself and each indicator's severity are not there.
$script:RiskIndicatorKql = @'
ExposureGraphNodes
| where NodeLabel in ("ai-agent", "copilot-studio-ai-agent")
| extend raw = todynamic(NodeProperties).rawData
| mv-apply e = EntityIds on (summarize TitleIds = make_set_if(tolower(extract(@"titleid=([^;]+)", 1, tostring(e.id))), tostring(e.type) == "A365RegistryAIAgentId"))
| mv-apply k = bag_keys(raw) to typeof(string) on (
    where k endswith "Indicator" and isnotnull(raw[k]) and tostring(raw[k]) != "false"
    | summarize Keys = make_list(k), Values = make_list(tostring(raw[k])))
| project Name = coalesce(tostring(raw.aiAgentMetadata.name), NodeName), Platform = tostring(raw.aiAgentMetadata.platform), TitleIds, Keys, Values
'@

# What Microsoft documents for the indicators it describes; any other indicator is shown by its name alone.
$script:RiskIndicatorNotes = @{
    'activeThreatIndicator'                        = 'Active security alerts are associated with the agent.'
    'weakInstructionsIndicator'                    = 'The instructions do not give enough guidance for safe and predictable behaviour.'
    'privilegedBusinessSystemAccessIndicator'      = 'The agent has write access to key business systems.'
    'privilegedSoftwareDevelopmentAccessIndicator' = 'The agent has access to software development systems.'
}

# The words for an indicator, from its name (privilegedBusinessSystemAccessIndicator: "Privileged business system access"), with
# the level when Defender records one, as it can for blast radius.
function Get-RiskIndicatorLabel {
    param([string]$Key, [object]$Value)
    $words = ($Key -replace 'Indicator$', '') -creplace '(?<=[a-z0-9])(?=[A-Z])', ' '
    $label = if ($words) { ($words.Substring(0, 1).ToUpperInvariant() + $words.Substring(1).ToLowerInvariant()) -creplace '\b(Ai|ai)\b', 'AI' -creplace '\b(Mcp|mcp)\b', 'MCP' } else { $Key }
    $text = if ($null -eq $Value -or $Value -is [string]) { [string]$Value } else { $Value | ConvertTo-Json -Compress -Depth 3 }
    if ($text -match '"[A-Za-z]*[Ll]evel"\s*:\s*"([^"]+)"') { '{0} ({1})' -f $label, $Matches[1] } else { $label }
}

# Every agent node in the exposure graph with its indicator names and values, read at most once in ten minutes.
function Get-AgentRiskIndicators {
    Get-HuntingCached 'riskindicators' {
        @(Invoke-HuntingQuery -Query $script:RiskIndicatorKql -Hint 'Risk indicators come from Security Exposure Management in Defender Advanced Hunting (ThreatHunting.Read.All). Defender assesses them with Microsoft 365 E7, or Agent 365.' | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.Name; Platform = [string]$_.Platform
                               TitleIds = @(ConvertTo-ObjectList $_.TitleIds | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $_ })
                               Keys = @(ConvertTo-ObjectList $_.Keys | ForEach-Object { [string]$_ }); Values = @(ConvertTo-ObjectList $_.Values) }
        })
    }
}

# One row per agent Defender assessed, with its indicators by name and every catalog entry its registry ids name (the catalog
# can list one agent twice, as a shared and a published entry). An agent the catalog does not list keeps the name Defender gives
# it. Agents with an active threat come first, then those with the most indicators. Being published is an indicator too, but so
# common that Notable does not count it.
function Get-RiskIndicatorRows {
    param([object[]]$Packages, [object[]]$Nodes)
    $byId = @{}
    foreach ($p in @($Packages)) { if ($p.id) { $byId[([string]$p.id).ToLowerInvariant()] = $p } }
    $order = { if ($_ -eq 'activeThreatIndicator') { 0 } elseif ($_ -eq 'publishedAgentIndicator') { 2 } else { 1 } }
    $rows = foreach ($n in @($Nodes)) {
        $listed = @($n.TitleIds | Where-Object { $byId.ContainsKey($_) } | ForEach-Object { $byId[$_] })
        $names = @($n.Keys); $values = @($n.Values)
        $byKey = @{}
        for ($i = 0; $i -lt $names.Count; $i++) { $byKey[$names[$i]] = $(if ($i -lt $values.Count) { $values[$i] } else { $null }) }
        $keys = @($byKey.Keys | Sort-Object @{ e = $order }, @{ e = { $_ } })
        [pscustomobject]@{
            Agent = $(if ($listed.Count) { [string]$listed[0].displayName } else { $n.Name }); Ids = @($listed | ForEach-Object { [string]$_.id }); Platform = $n.Platform; Assessed = $true
            Indicators = @($keys | ForEach-Object { Get-RiskIndicatorLabel -Key $_ -Value $byKey[$_] }); Keys = $keys
            Notable = @($keys | Where-Object { $_ -ne 'publishedAgentIndicator' }).Count; ActiveThreat = [bool]($keys -contains 'activeThreatIndicator')
        }
    }
    @($rows | Sort-Object @{ e = { -[int]$_.ActiveThreat } }, @{ e = { -$_.Notable } }, Agent)
}

# How many agents carry each indicator, the most common first.
function Get-RiskIndicatorSummary {
    param([object[]]$Rows)
    @($Rows | ForEach-Object { $_.Indicators } | Group-Object | Sort-Object @{ e = { -$_.Count } }, Name | ForEach-Object { [pscustomobject]@{ Indicator = $_.Name; Agents = $_.Count } })
}

# Microsoft Entra ID Protection's risk detections for agents: why Entra rated an agent at risk, such as a sign-in spike, unfamiliar
# resource access or an administrator confirming it compromised. Entra keeps 90 days. Reading them needs IdentityRiskEvent.Read.All
# and a role such as Security Reader; without it everything else still shows. Beta only.
$script:AgentRiskDetectionBase = 'https://graph.microsoft.com/beta/identityProtection/agentRiskDetections'
$script:AgentRiskDetectionTypes = @{
    adminConfirmedAgentCompromised = @('Confirmed compromised', 'An administrator confirmed the agent compromised.')
    earlyLifeMaliciousActivity     = @('Early life malicious activity', 'The newly created agent immediately behaved like an attacker.')
    entraDirectoryReconnaissance   = @('Entra directory reconnaissance', 'The agent performed suspicious reconnaissance or high-risk directory operations.')
    failedAccessAttempt            = @('Failed access attempt', 'The agent tried and failed to reach resources it is not authorized for, which can mean its token is being replayed.')
    threatIntelligenceAccount      = @('Microsoft Entra threat intelligence', 'Microsoft saw activity consistent with known attack patterns.')
    signInSpike                    = @('Sign-in spike', 'The agent signed in far more often than usual, which can mean automation or a toolkit.')
    suspiciousCredentialUsage      = @('Suspicious credential usage', 'New credentials were added to the agent''s blueprint and then used.')
    unfamiliarResourceAccess       = @('Unfamiliar resource access', 'The agent targeted resources it does not usually access.')
    aiCompoundAccountRisk          = @('Unified risk signals', 'Entra raised the agent''s risk by combining signals from other Microsoft security products, such as Security for AI in Defender.')
}

# The words for a detection type, from Microsoft's list or, for a type added later, from its name.
function Get-RiskDetectionLabel {
    param([string]$Type)
    if ($script:AgentRiskDetectionTypes.ContainsKey($Type)) { $script:AgentRiskDetectionTypes[$Type][0] } else { Get-RiskIndicatorLabel -Key $Type }
}

# Every agent risk detection of the last 90 days, read at most once in ten minutes.
function Get-AgentRiskDetections {
    Get-HuntingCached 'agentriskdetections' {
        $since = (Get-Date).ToUniversalTime().AddDays(-90).ToString('yyyy-MM-ddTHH:mm:ssZ')
        @(Get-GraphAll -Uri ('{0}?$filter=detectedDateTime ge {1}&$top=500' -f $script:AgentRiskDetectionBase, $since) -Headers @{ Prefer = 'include-unknown-enum-members' } | ForEach-Object {
            [pscustomobject]@{
                Type = [string]$_.riskEventType; Label = (Get-RiskDetectionLabel ([string]$_.riskEventType)); Level = [string]$_.riskLevel; State = [string]$_.riskState
                IdentityId = ([string]$_.identityId).ToLowerInvariant(); IdentityType = [string]$_.identityType; Name = [string]$_.displayName
                Detected = $(if ($_.detectedDateTime) { [datetimeoffset]$_.detectedDateTime } else { $null })
            }
        })
    }
}

# Adds Entra's detections to the risk indicator rows. A detection goes to the row of its catalog agent, found through the agent
# identity or, for an agent's user account, through its parent identity. A detection whose agent has no row, such as one for a
# blueprint or for an identity Defender has not assessed, gets a row of its own. Rows with an active threat or a detection still
# at risk come first.
function Add-RiskDetectionRows {
    param([object[]]$Rows, [object[]]$Packages, [object[]]$Detections, [hashtable]$UsersByIdentity = @{})
    $catalogOf = @{}
    foreach ($p in @($Packages)) {
        if (-not $p.agentIdentityId) { continue }
        $k = ([string]$p.agentIdentityId).ToLowerInvariant()
        $catalogOf[$k] = @(@($catalogOf[$k]) + [string]$p.id | Where-Object { $_ })
    }
    $parentOf = @{}
    foreach ($id in @($UsersByIdentity.Keys)) { foreach ($u in @($UsersByIdentity[$id])) { if ($u) { $parentOf[([string]$u).ToLowerInvariant()] = ([string]$id).ToLowerInvariant() } } }
    $rowOf = @{}
    foreach ($r in @($Rows)) {
        $r | Add-Member -NotePropertyName Detections -NotePropertyValue @() -Force
        foreach ($id in @($r.Ids)) { $rowOf[([string]$id).ToLowerInvariant()] = $r }
    }
    $extra = [ordered]@{}
    foreach ($d in @($Detections)) {
        $identity = if ($d.IdentityType -eq 'agentUser' -and $parentOf.ContainsKey($d.IdentityId)) { $parentOf[$d.IdentityId] } else { $d.IdentityId }
        $ids = @($catalogOf[$identity] | Where-Object { $_ })
        $row = @($ids | ForEach-Object { $rowOf[$_.ToLowerInvariant()] } | Where-Object { $_ })[0]
        if (-not $row) {
            $key = if ($ids.Count) { $ids[0].ToLowerInvariant() } else { "entra:$identity" }
            if (-not $extra.Contains($key)) {
                $p = if ($ids.Count) { @($Packages | Where-Object { [string]$_.id -eq $ids[0] })[0] }
                $extra[$key] = [pscustomobject]@{ Agent = $(if ($p) { [string]$p.displayName } else { $d.Name }); Ids = $ids; Platform = ''; Assessed = $false
                                                  Indicators = @(); Keys = @(); Notable = 0; ActiveThreat = $false; Detections = @() }
                foreach ($id in $ids) { $rowOf[$id.ToLowerInvariant()] = $extra[$key] }
            }
            $row = $extra[$key]
        }
        $row.Detections = @($row.Detections) + $d
    }
    $all = @(@($Rows) + @($extra.Values))
    foreach ($r in $all) { $r | Add-Member -NotePropertyName AtRisk -NotePropertyValue ([bool]@($r.Detections | Where-Object { $_.State -in 'atRisk', 'confirmedCompromised' }).Count) -Force }
    @($all | Sort-Object @{ e = { -[int]($_.ActiveThreat -or $_.AtRisk) } }, @{ e = { -($_.Notable + @($_.Detections).Count) } }, Agent)
}

# An agent's detections in one line, one entry per type with the latest, the most recent type first:
# "Sign-in spike x3 (high, atRisk, 2026-11-01)".
function Format-RiskDetections {
    param([object[]]$Detections)
    (@($Detections | Where-Object { $_ } | Group-Object Label | Sort-Object @{ e = { @($_.Group | Sort-Object Detected -Descending)[0].Detected }; Descending = $true } | ForEach-Object {
        $last = @($_.Group | Sort-Object Detected -Descending)[0]
        '{0}{1} ({2}, {3}{4})' -f $_.Name, $(if ($_.Count -gt 1) { " x$($_.Count)" } else { '' }), $last.Level, $last.State, $(if ($last.Detected) { ', ' + $last.Detected.ToString('yyyy-MM-dd') } else { '' })
    }) -join '; ')
}

# The agents worth listing: those with an indicator other than "Published agent", or with an Entra detection.
function Select-NotableRiskRows {
    param([object[]]$Rows)
    @($Rows | Where-Object { $_.Notable -or @($_.Detections | Where-Object { $_ }).Count })
}

# Each catalog entry's risk indicators and Entra detections for the console, by catalog id in lower case. Detections are $null
# when they were not read (no permission), and then rows carry no Entra columns.
function Get-RiskSignalMap {
    param([object[]]$Packages, [object[]]$Nodes, [object[]]$Detections, [hashtable]$UsersByIdentity = @{})
    $rows = @(Get-RiskIndicatorRows -Packages $Packages -Nodes $Nodes)
    if ($null -ne $Detections) { $rows = @(Add-RiskDetectionRows -Rows $rows -Packages $Packages -Detections $Detections -UsersByIdentity $UsersByIdentity) }
    $map = @{}
    foreach ($r in $rows) { foreach ($id in @($r.Ids)) { if ($id) { $map[([string]$id).ToLowerInvariant()] = $r } } }
    $map
}

# The console's cells for one entry: the indicators and the detections as text, each with a value to sort by (an active threat
# or a detection still at risk first, then how many).
function Get-RiskSignalCells {
    param([object]$Entry)
    $det = @($Entry.Detections | Where-Object { $_ })
    [pscustomobject]@{
        Indicators = (@($Entry.Indicators) -join '; '); IndicatorsSort = [int]$Entry.Notable + $(if ($Entry.ActiveThreat) { 100 } else { 0 })
        EntraRisk = $(if ($det.Count) { Format-RiskDetections $det } else { '' }); EntraRiskSort = $det.Count + $(if ($Entry.AtRisk) { 1000 } else { 0 })
    }
}

# Does an entry match the console's Indicators filter: notable (an indicator besides Published agent), activeThreat, or entra
# (a detection still at risk)?
function Test-RiskSignalMatch {
    param([object]$Entry, [string]$Mode)
    if (-not $Entry) { return $false }
    switch ($Mode) {
        'notable'      { [bool]$Entry.Notable }
        'activeThreat' { [bool]$Entry.ActiveThreat }
        'entra'        { [bool]$Entry.AtRisk }
        default        { $false }
    }
}

# Detections per type: how many, how many are still at risk, and on how many identities.
function Get-RiskDetectionSummary {
    param([object[]]$Detections)
    @($Detections | Group-Object Label | Sort-Object @{ e = { -$_.Count } }, Name | ForEach-Object {
        [pscustomobject]@{ Detection = $_.Name; Count = $_.Count; AtRisk = @($_.Group | Where-Object { $_.State -in 'atRisk', 'confirmedCompromised' }).Count
                           Identities = @($_.Group | ForEach-Object { $_.IdentityId } | Get-Distinct).Count }
    })
}

# Does a permission list satisfy the filter: any permission, a Microsoft Graph application permission, or an MCP server permission?
function Test-PermissionMatch {
    param([object[]]$Perms, [string]$Mode)
    $p = @(Get-ItemList $Perms)
    switch ($Mode) {
        'any'      { $p.Count -gt 0 }
        'graphapp' { @($p | Where-Object { $_.Kind -eq 'Application' -and $_.Resource -eq 'Microsoft Graph' }).Count -gt 0 }
        'mcp'      { @($p | Where-Object { $_.Permission -like 'McpServers.*' -or $_.Resource -like '*MCP*' -or $_.Resource -eq 'Agent Tools' }).Count -gt 0 }
        default    { $true }
    }
}

# Text rendering of the detail object for the console.
function Show-AgentDetail {
    param([object]$Detail)
    $section = { param($title, $dict) Write-Host "`n$title" -ForegroundColor Cyan; foreach ($k in $dict.Keys) { if ($null -ne $dict[$k] -and "$($dict[$k])" -ne '') { Write-Host ('  {0,-34} {1}' -f $k, $dict[$k]) } } }
    & $section 'OVERVIEW' $Detail.Overview
    & $section 'SHARING AND AVAILABILITY' $Detail.Sharing
    Write-Host "`nTOOLS ($($Detail.Tools.Count)) AND MCP SERVERS ($($Detail.McpServers.Count))" -ForegroundColor Cyan
    if ($Detail.Tools.Count -or $Detail.McpServers.Count) { @($Detail.McpServers | Select-Object @{ n = 'kind'; e = { 'MCP server' } }, Name, Type, Authentication, Approval) + @($Detail.Tools | Select-Object @{ n = 'kind'; e = { 'tool' } }, Name, Type, Authentication, Approval) | Format-Table -AutoSize | Out-Host }
    else { Write-Host '  (none declared)' }
    if ($Detail.DataSources.Count) { Write-Host "`nDATA SOURCES" -ForegroundColor Cyan; $Detail.DataSources | ForEach-Object { Write-Host "  $_" } }
    if ($Detail.Capabilities.Count) { Write-Host "`nCAPABILITIES: $($Detail.Capabilities -join ', ')" -ForegroundColor Cyan }
    Write-Host "`nPERMISSIONS ($($Detail.Permissions.Count))" -ForegroundColor Cyan
    if ($Detail.Permissions.Count) { $Detail.Permissions | Format-Table -AutoSize | Out-Host } else { Write-Host '  (none found for the agent identity or its blueprint)' }
    & $section 'RISK SIGNALS' $Detail.Risk
    & $section 'IDENTITY AND OWNERSHIP' $Detail.Identity
    & $section 'USAGE' $Detail.Usage
}

# One row per agent for -Inventory: the catalog record plus the Defender columns; -Deep adds usage and sharing per agent.
function Get-InventoryRows {
    param([object[]]$Packages, [hashtable]$InfoTable, [switch]$Deep, [switch]$WithPermissions, [hashtable]$IndicatorMap = @{})
    Initialize-UserCache -Ids @($Packages | ForEach-Object { $_.ownerId })
    $detailMap = if ($Deep) { Get-PackageDetailMap -Ids @($Packages | ForEach-Object { $_.id }) } else { @{} }
    $permMap = if ($WithPermissions) {
        Get-PermissionsBulk -Items @($Packages | Where-Object { $_.agentIdentityId } | ForEach-Object {
            @{ Key = $_.id; ServicePrincipalId = $_.agentIdentityId; BlueprintAppId = $InfoTable[$_.id.ToLowerInvariant()].BlueprintId } })
    } else { @{} }
    foreach ($p in $Packages) {
        $info = $InfoTable[$p.id.ToLowerInvariant()]
        $owner = Get-UserInfo $p.ownerId
        $row = [ordered]@{
            Name = $p.displayName; Id = $p.id; Kind = Get-TypeLabel $p.type; Platform = (Get-PlatformLabel $p $info)
            Publisher = $p.publisher; Status = $(if ($p.isBlocked) { 'Blocked' } else { 'Active' })
            Owner = $(if ($owner.Exists) { $owner.Upn } elseif ($p.ownerId -and $p.ownerId -ne '00000000-0000-0000-0000-000000000000') { '(account no longer exists)' } else { '' })
            Version = $p.version; Created = $(if ($p.createdDateTime) { ([datetimeoffset]$p.createdDateTime).ToString('yyyy-MM-dd') }); Modified = $(if ($p.lastModifiedDateTime) { ([datetimeoffset]$p.lastModifiedDateTime).ToString('yyyy-MM-dd') })
            Published = $info.PublishedStatus; Channels = ($info.Channels -join ', '); Model = $info.Model
            ToolCount = @(Get-ItemList $info.Tools).Count; Tools = (Get-NameText $info.Tools); McpServers = (Get-NameText $info.McpServers)
            DataSources = ($info.DataSources -join '; '); Capabilities = ($info.Capabilities -join '; ')
            SharedWithCount = [int]$info.SharedCount; AgentIdentity = $p.agentIdentityId
            RiskIndicators = [string]$IndicatorMap[([string]$p.id).ToLowerInvariant()]
        }
        if ($Deep) {
            foreach ($c in 'AvailableTo', 'DeployedTo', 'CatalogSharedWith', 'ActiveUsers', 'Sessions', 'LastUsed') { $row[$c] = '' }
            $d = $detailMap[$p.id]
            if ($d) {
                $row.AvailableTo = $d.availableTo; $row.DeployedTo = $d.deployedTo
                $row.CatalogSharedWith = @(Get-ItemList $d.sharedWithUsersAndGroups).Count
                $row.ActiveUsers = $d.activeUsers; $row.Sessions = $d.totalSessions
                $row.LastUsed = if ($d.lastUsedDateTime) { ([datetimeoffset]$d.lastUsedDateTime).ToString('yyyy-MM-dd') } else { 'never' }
            } else { $row.AvailableTo = 'error' }
        }
        if ($WithPermissions) {
            $perms = @(Get-ItemList $permMap[[string]$p.id])
            $row.PermissionCount = $perms.Count
            $row.Permissions = (($perms | ForEach-Object { "$($_.Resource):$($_.Permission)" }) -join '; ')
        }
        [pscustomobject]$row
    }
}

# Maps every identifier an agent can appear under in telemetry (registry id, Entra agent id,
# observability id, platform source id, bot id) to its catalog id. Package ids equal AgentsInfo titleId.
$InventoryKql = @'
let inv = materialize(AgentsInfo
    | summarize arg_max(Timestamp, EntraAgentID, ObservabilityID, SourceAgentId, RawAgentInfo) by AgentId
    | extend r = todynamic(RawAgentInfo)
    | project CatalogId = tolower(tostring(r.titleId)),
              Keys = pack_array(tolower(tostring(AgentId)), tolower(tostring(EntraAgentID)),
                                tolower(tostring(ObservabilityID)), tolower(tostring(SourceAgentId)),
                                tolower(tostring(r.botId)))
    | mv-expand Key = Keys to typeof(string)
    | where isnotempty(Key) and isnotempty(CatalogId)
    | distinct CatalogId, Key);

'@

# Identifiers a catalog package can be matched on. Display names are excluded: they are not unique.
function Get-PackageKeys {
    param([object]$Package)
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($v in $Package.id, $Package.appId, $Package.manifestId, $Package.agentIdentityId) {
        if ($v) { $k = $v.ToString().ToLowerInvariant(); if ($seen.Add($k)) { $k } }
    }
}

# An agent id as Defender records it, in lower case, then the id inside it when it is scoped to a Power Platform environment.
# Copilot Studio names an agent built with Agent Builder by its environment and manifest id, Default-<tenant>_<manifest id>,
# and the catalog keeps the manifest id.
function Get-AgentKeyForms {
    param([string]$Key)
    $k = $Key.Trim().ToLowerInvariant()
    if (-not $k) { return }
    $k
    $guid = '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
    if ($k -match "^(default-)?${guid}_(?<id>${guid})$") { $Matches['id'] }
}

function Invoke-HuntingQuery {
    param([string]$Query, [string]$Hint)
    try {
        $resp = Invoke-Graph -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' `
            -Body (@{ Query = $Query } | ConvertTo-Json) -ContentType 'application/json'
    } catch {
        throw ("Advanced Hunting query failed ({0}). {1}" -f $_.Exception.Message, $Hint)
    }
    @($resp.results)
}

# Build a lookup of  catalog id (lowercased)  ->  last telemetry timestamp, from Defender
# Advanced Hunting over the retained window (Defender keeps ~30 days).
function Get-ActivityIndex {
    $win = 30   # full retention: the index must reach back past the stale cutoff
    $kql = if ($HuntingQuery) { $HuntingQuery } else { $InventoryKql + @"
CloudAppEvents
| where Timestamp > ago(${win}d)
| where ActionType in ("InvokeAgent", "InferenceCall", "ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer",
                       "ConnectedAIAppInteraction", "CopilotInteraction", "AISpanOutput")
| extend d = todynamic(RawEventData)
| extend Keys = pack_array(tolower(tostring(coalesce(d.AgentId, d.agentId))),
                           tolower(tostring(d.TargetAgentId)), tolower(tostring(d.PlatformTargetAgentId)))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| summarize LastActivity = max(Timestamp) by Key
| join kind=leftouter inv on Key
| summarize LastActivity = max(LastActivity) by Key = coalesce(CatalogId, Key)
"@ }

    $rows = Invoke-HuntingQuery -Query $kql -Hint "Check ThreatHunting.Read.All consent, an E5/Defender license, and that 'Security for AI' is onboarded. Use -By modified to fall back to manifest age."
    $idx = @{}
    foreach ($row in $rows) {
        $k = [string]$row.Key
        if ([string]::IsNullOrWhiteSpace($k)) { continue }
        $k = $k.ToLowerInvariant()
        $ts = [datetimeoffset]$row.LastActivity
        if (-not $idx.ContainsKey($k) -or $ts -gt $idx[$k]) { $idx[$k] = $ts }
    }
    $idx
}

# The packages a filter should look at: the caller's own list when it already holds the catalog, otherwise a fresh read.
function Select-PackageSet {
    param([object[]]$Packages, [switch]$Supplied, [switch]$AgentsOnly)
    if ($Supplied) { return @($Packages | Where-Object { -not $AgentsOnly -or @($_.supportedHosts) -contains 'Copilot' }) }
    @(Get-Packages -AgentsOnly:$AgentsOnly)
}

# Return agent packages annotated with a StaleSince datetimeoffset ($null = never/unknown),
# filtered to those stale beyond the cutoff. $By selects the signal.
function Get-StalePackages {
    param([int]$Days, [ValidateSet('activity', 'modified')][string]$By, [switch]$AgentsOnly,
          [switch]$IncludeNeverSeen, [object[]]$Packages)
    $cutoff = [datetimeoffset]((Get-Date).ToUniversalTime().AddDays(-$Days))
    $pkgs = @(Select-PackageSet -Packages $Packages -Supplied:$PSBoundParameters.ContainsKey('Packages') -AgentsOnly:$AgentsOnly)

    if ($By -eq 'modified') {
        $out = foreach ($p in $pkgs) {
            $since = $null
            if ($p.lastModifiedDateTime) { try { $since = [datetimeoffset]$p.lastModifiedDateTime } catch { Write-Verbose $_.Exception.Message } }
            if ($null -ne $since -and $since -lt $cutoff) {
                $p | Add-Member -NotePropertyName StaleSince -NotePropertyValue $since -Force -PassThru
            }
        }
        return @($out | Sort-Object StaleSince)
    }

    $idx = Get-HuntingCached 'activity' { Get-ActivityIndex }
    $out = foreach ($p in $pkgs) {
        $last = $null
        foreach ($k in (Get-PackageKeys $p)) {
            if ($idx.ContainsKey($k) -and ($null -eq $last -or $idx[$k] -gt $last)) { $last = $idx[$k] }
        }
        # Default: stale only if the agent HAS reported telemetry but its last event predates the
        # cutoff. -IncludeNeverSeen also flags agents that never appear in telemetry at all.
        $isStale = if ($null -eq $last) { [bool]$IncludeNeverSeen } else { $last -lt $cutoff }
        if ($isStale) {
            $p | Add-Member -NotePropertyName StaleSince -NotePropertyValue $last -Force -PassThru
        }
    }
    # nulls (never seen) first, then oldest activity
    return @($out | Sort-Object @{ e = { $null -ne $_.StaleSince } }, StaleSince)
}

# Interactive multi-select over ANY set of package objects (full catalog or a stale subset).
# Uses Out-GridView -PassThru when available, else a numbered menu that accepts comma lists
# and ranges, e.g.  1,3,5-7  or  all. Returns the chosen subset (objects carry id + displayName).
function Invoke-Picker {
    param([object[]]$Packages, [string]$Title = 'Select agents (Ctrl/Shift for multiple), then OK')
    $pkgs = @($Packages | Sort-Object displayName)
    if ($pkgs.Count -eq 0) { return @() }
    $hasStale = $pkgs[0].PSObject.Properties.Name -contains 'StaleSince'

    # Flat view rows that keep id + displayName so the action step works on the picked objects.
    $view = $pkgs | ForEach-Object {
        $o = [ordered]@{ displayName = $_.displayName; isBlocked = $_.isBlocked }
        if ($hasStale) {
            $o.lastSeen = if ($_.StaleSince) { $_.StaleSince.ToString('yyyy-MM-dd') } else { 'never/none' }
            $o.idleDays = if ($_.StaleSince) { [int]([datetimeoffset]::UtcNow - $_.StaleSince).TotalDays } else { $null }
        } else {
            $o.hosts = ($_.supportedHosts) -join ','
        }
        $o.id = $_.id
        [pscustomobject]$o
    }

    if (Get-Command Out-GridView -ErrorAction SilentlyContinue) {
        return @($view | Out-GridView -Title $Title -PassThru)
    }

    Write-Host "`n$Title`n" -ForegroundColor Cyan
    for ($i = 0; $i -lt $view.Count; $i++) {
        $flag  = if ($view[$i].isBlocked) { '[blocked]' } else { '         ' }
        $extra = if ($hasStale) { '  (idle {0}d, seen {1})' -f $view[$i].idleDays, $view[$i].lastSeen } else { '' }
        '{0,3}) {1} {2}{3}' -f ($i + 1), $flag, $view[$i].displayName, $extra | Write-Host
    }
    $entry = Read-Host "`nSelect (e.g. 1,3,5-7 or 'all', blank to cancel)"
    if ([string]::IsNullOrWhiteSpace($entry)) { return @() }

    $idx = New-Object System.Collections.Generic.HashSet[int]
    if ($entry.Trim() -eq 'all') {
        0..($view.Count - 1) | ForEach-Object { [void]$idx.Add($_) }
    } else {
        foreach ($tok in $entry -split ',') {
            $tok = $tok.Trim()
            if ($tok -match '^\d+$') {
                [void]$idx.Add([int]$tok - 1)
            } elseif ($tok -match '^(\d+)\s*-\s*(\d+)$') {
                ([int]$Matches[1] - 1)..([int]$Matches[2] - 1) | ForEach-Object { [void]$idx.Add($_) }
            } elseif ($tok) {
                Write-Warning "Ignoring unrecognized selection '$tok'."
            }
        }
    }
    @($idx | Where-Object { $_ -ge 0 -and $_ -lt $view.Count } | Sort-Object | ForEach-Object { $view[$_] })
}

# Preview table for a stale set: shows when each agent was last seen and how many days idle.
function Show-StalePreview {
    param([object[]]$Packages, [string]$Basis)
    $label = if ($Basis -eq 'activity') { 'lastActivity' } else { 'lastModified' }
    $Packages | Select-Object displayName, id,
        @{ n = $label;   e = { if ($_.StaleSince) { $_.StaleSince.ToString('yyyy-MM-dd') } else { 'never/none' } } },
        @{ n = 'idleDays'; e = { if ($_.StaleSince) { [int]([datetimeoffset]::UtcNow - $_.StaleSince).TotalDays } else { $null } } },
        isBlocked |
        Format-Table -AutoSize | Out-Host
}

# Query Defender Advanced Hunting for risk signals per agent and return Key -> risk info.
# Signals are Security for AI alerts and, because Defender can detect without alerting, the
# agent-attributed behaviors in BehaviorInfo/BehaviorEntities. Behaviors carry no severity, so one
# is assigned: a block (an attack was stopped) ranks High, an audit/detect (seen, not stopped) Medium.
function Get-RiskyIndex {
    param([int]$Days, [ValidateSet('Both', 'Alerts', 'Detections')][string]$Source = 'Both')
    $alertLeg = @"
let alerts = AlertInfo
    | where Timestamp > ago(win)
    | where DetectionSource in ("Security for AI", "Microsoft Security for AI")
         or ServiceSource in ("Security for AI", "Microsoft Security for AI")
    | join kind=inner (
        AlertEvidence
        | where Timestamp > ago(win + 1d) and EntityType == "AIAgent"
        | extend af = todynamic(AdditionalFields)
        | project AlertId, AgentKey = tolower(tostring(coalesce(af.AgentId, af.agentId)))
        | where isnotempty(AgentKey)
        | distinct AlertId, AgentKey ) on AlertId
    | join kind=leftouter inv on `$left.AgentKey == `$right.Key
    | project Key = coalesce(CatalogId, AgentKey), Kind = "Alert", SignalId = AlertId, Timestamp,
              Rank = case(Severity == "High", 4, Severity == "Medium", 3, Severity == "Low", 2, Severity == "Informational", 1, 0),
              Reason = Title, Category;

"@
    $detectionLeg = @"
let names = AgentsInfo
    | summarize arg_max(Timestamp, *) by AgentId
    | extend r = todynamic(RawAgentInfo)
    | summarize cnt = count(), CatalogId = take_any(tolower(tostring(r.titleId))) by NameKey = tolower(Name)
    | where cnt == 1 and isnotempty(CatalogId);
let rtp = BehaviorEntities
    | where Timestamp > ago(win)
    | where EntityType == "AIAgent" and ActionType in ("BehaviorAgentRTPAudit", "BehaviorAgentRTPBlock")
    | extend af = todynamic(AdditionalFields)
    | project BehaviorId, ActionType, Timestamp, AgentKey = tolower(tostring(af.AgentId))
    | where isnotempty(AgentKey)
    | join kind=leftouter inv on `$left.AgentKey == `$right.Key
    | join kind=leftouter (BehaviorInfo | where Timestamp > ago(win + 1d) and ActionType startswith "BehaviorAgentRTP"
        | project BehaviorId, Categories, BlockReason = tostring(todynamic(AdditionalFields).BlockReason)) on BehaviorId
    | project Key = coalesce(CatalogId, AgentKey), Kind = "Detection", SignalId = BehaviorId, Timestamp,
              Rank = iff(ActionType == "BehaviorAgentRTPBlock", 4, 3),
              Reason = iff(ActionType == "BehaviorAgentRTPBlock", strcat("Real-time protection blocked: ", coalesce(BlockReason, "interaction")), "Real-time protection detection (audit)"),
              Category = tostring(todynamic(Categories)[0]);
let shield = BehaviorInfo
    | where Timestamp > ago(win) and ActionType startswith "BehaviorPromptShield"
    | extend NameKey = tolower(tostring(todynamic(AdditionalFields).AgentName))
    | join kind=inner names on NameKey
    | project Key = CatalogId, Kind = "Detection", SignalId = BehaviorId, Timestamp,
              Rank = iff(ActionType endswith "Block", 4, 3),
              Reason = iff(ActionType endswith "Block", "Prompt Shield blocked a jailbreak attempt", "Prompt Shield detected a jailbreak attempt"),
              Category = "Jailbreak";

"@
    $legs = switch ($Source) { 'Alerts' { 'alerts' } 'Detections' { 'rtp, shield' } default { 'alerts, rtp, shield' } }
    $prefix = $InventoryKql + "let win = ${Days}d;`n" +
              $(if ($Source -ne 'Detections') { $alertLeg }) + $(if ($Source -ne 'Alerts') { $detectionLeg })
    $kql = if ($HuntingQuery) { $HuntingQuery } else { $prefix + @"
union $legs
| summarize AlertCount = dcountif(SignalId, Kind == "Alert"), DetectionCount = dcountif(SignalId, Kind == "Detection"),
            SevRank = max(Rank), LastAlert = max(Timestamp),
            Reasons = make_set(Reason, 8), Categories = make_set(Category, 6) by Key
| extend Severity = case(SevRank == 4, "High", SevRank == 3, "Medium", SevRank == 2, "Low", SevRank == 1, "Informational", "-")
"@ }
    $rows = Invoke-HuntingQuery -Query $kql -Hint "Check ThreatHunting.Read.All consent, an E5/Defender license, and that 'Security for AI' is onboarded."
    # make_set columns come back as arrays (or a JSON string); normalize to a "; "-joined string.
    $joinSet = {
        param($v)
        if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { Write-Verbose $_.Exception.Message } }
        (@($v) | ForEach-Object { [string]$_ } | Where-Object { $_ }) -join '; '
    }
    $idx = @{}
    foreach ($row in $rows) {
        $forms = @(Get-AgentKeyForms ([string]$row.Key))
        if (-not $forms.Count) { continue }
        $entry = [pscustomobject]@{
            AlertCount     = [int]$row.AlertCount
            DetectionCount = [int]$row.DetectionCount
            Severity       = [string]$row.Severity
            LastAlert      = if ($row.LastAlert) { [datetimeoffset]$row.LastAlert } else { $null }
            Reasons        = (& $joinSet $row.Reasons)
            Categories     = (& $joinSet $row.Categories)
        }
        $idx[$forms[0]] = $entry
        foreach ($k in @($forms | Select-Object -Skip 1)) { if (-not $idx.ContainsKey($k)) { $idx[$k] = $entry } }
    }
    $idx
}

# Rank a severity string so we can filter/sort (higher = worse).
function Get-SevRank { param([string]$S)
    switch ($S) { 'High' { 4 } 'Medium' { 3 } 'Low' { 2 } 'Informational' { 1 } default { 0 } } }

# Return agent packages with at least MinAlerts signals (alerts plus detections) at or above MinSeverity, annotated with risk info.
function Get-RiskyPackages {
    param([int]$Days, [int]$MinAlerts, [string]$MinSeverity, [switch]$AgentsOnly,
          [ValidateSet('Both', 'Alerts', 'Detections')][string]$Source = 'Both', [object[]]$Packages)
    $idx = Get-RiskCached -Days $Days -Source $Source
    $minRank = Get-SevRank $MinSeverity
    $out = foreach ($p in (Select-PackageSet -Packages $Packages -Supplied:$PSBoundParameters.ContainsKey('Packages') -AgentsOnly:$AgentsOnly)) {
        $hit = Get-PackageRisk -Package $p -Index $idx
        if ($hit -and ($hit.AlertCount + $hit.DetectionCount) -ge $MinAlerts -and (Get-SevRank $hit.Severity) -ge $minRank) {
            Add-Member -InputObject $p -Force -PassThru -NotePropertyMembers ([ordered]@{
                RiskAlerts = $hit.AlertCount; RiskDetections = $hit.DetectionCount; RiskSeverity = $hit.Severity
                RiskReasons = $hit.Reasons; RiskCategories = $hit.Categories; RiskLastAlert = $hit.LastAlert })
        }
    }
    # worst first: by severity, then total signals
    @($out | Sort-Object -Property @{ e = { Get-SevRank $_.RiskSeverity } ; Descending = $true },
                                   @{ e = { $_.RiskAlerts + $_.RiskDetections } ; Descending = $true })
}

# Preview table for a risky set (severity, signal counts, and WHY / reasons).
function Show-RiskyPreview {
    param([object[]]$Packages)
    $Packages | Select-Object `
        @{ n = 'severity';   e = { $_.RiskSeverity } },
        @{ n = 'alerts';     e = { $_.RiskAlerts } },
        @{ n = 'detections'; e = { $_.RiskDetections } },
        displayName,
        @{ n = 'why'; e = { $_.RiskReasons } },
        @{ n = 'categories'; e = { $_.RiskCategories } },
        @{ n = 'lastSignal'; e = { if ($_.RiskLastAlert) { $_.RiskLastAlert.ToString('yyyy-MM-dd') } else { '-' } } },
        isBlocked, id |
        Format-Table -AutoSize -Wrap | Out-Host
}

# Single seam over ShouldProcess so -WhatIf applies to every write.
function Test-Proceed {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'Delegates to the script-level ShouldProcess so -WhatIf covers every write.')]
    param([string]$Target, [string]$Verb)
    $PSCmdlet.ShouldProcess($Target, $Verb)
}

# Ask once before a batch write. -Force and -WhatIf skip the prompt; a picker selection counts as consent.
function Confirm-Batch {
    param([int]$Count, [string]$Action, [switch]$Implied)
    if ($Implied -or $Force -or $WhatIfPreference) { return $true }
    (Read-Host ("Proceed to {0} {1} package(s)? [y/N]" -f $Action, $Count)) -match '^(y|yes)$'
}

# AI activity from the Microsoft Purview audit log. DSPM's Activity Explorer has no API of its own; it is a view over the
# unified audit log, which Graph exposes as asynchronous searches (AuditLogsQuery.Read.All). Each search is created,
# polled until it succeeds, then its records are read. Large ranges are split into windows so no single search grows
# past the service's record limit.
$script:AiActivityCache = $null

# Wait without freezing the console: while its window is open, keep handling the window's messages in short steps.
function Wait-Responsive {
    param([double]$Seconds)
    if ($Seconds -le 0) { return }
    $window = Get-Variable -Name w -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if (-not $window -or -not $window.IsVisible) { Start-Sleep -Milliseconds ([int][Math]::Ceiling($Seconds * 1000)); return }
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        $window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background)
        Start-Sleep -Milliseconds 100
    }
}

# Run a search after typing pauses rather than on every keystroke. Timers are kept by box name so the handlers can find
# them from the sender.
$script:TypingTimers = @{}
function Register-TypingPause {
    param([object]$Box, [scriptblock]$Action, [int]$Milliseconds = 250)
    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds($Milliseconds)
    $timer.Tag = [string]$Box.Name
    $script:TypingTimers[[string]$Box.Name] = @{ Timer = $timer; Action = $Action }
    $timer.Add_Tick({ param($s) $s.Stop(); & $script:TypingTimers[[string]$s.Tag].Action })
    $Box.Add_TextChanged({ param($s) $timer = $script:TypingTimers[[string]$s.Name].Timer; $timer.Stop(); $timer.Start() })
}

# Sleep in short steps so a caller (the GUI) can keep its window responsive.
function Wait-AuditPoll {
    param([double]$Seconds, [scriptblock]$OnWait)
    $end = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $end) {
        if ($OnWait) { & $OnWait $null }
        Start-Sleep -Milliseconds 250
    }
}

function Start-AuditSearch {
    param([string]$Name, [datetime]$Start, [datetime]$End, [string[]]$RecordTypes, [string[]]$Operations)
    $body = @{ displayName = $Name; filterStartDateTime = $Start.ToUniversalTime().ToString('o'); filterEndDateTime = $End.ToUniversalTime().ToString('o') }
    if ($RecordTypes) { $body.recordTypeFilters = @($RecordTypes) }
    if ($Operations) { $body.operationFilters = @($Operations) }
    $q = Invoke-Graph -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/auditLog/queries' -Body ($body | ConvertTo-Json) -ContentType 'application/json'
    $q.id
}

# Wait for a search to finish and return its records (null on failure).
function Complete-AuditSearch {
    param([string]$Id, [scriptblock]$OnWait, [int]$TimeoutMinutes = 20)
    $base = "https://graph.microsoft.com/v1.0/security/auditLog/queries/$Id"
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes); $interval = 5
    while ($true) {
        try { $q = Invoke-Graph -Uri $base } catch { throw "Checking an audit search failed: $($_.Exception.Message)" }
        if ($q.status -notin 'notStarted', 'running' -or (Get-Date) -ge $deadline) { break }
        Wait-AuditPoll -Seconds $interval -OnWait $OnWait
        if ($interval -lt 15) { $interval += 2 }
    }
    if ($q.status -ne 'succeeded') { Write-Warning ("An audit search ended as '{0}'; its records are missing." -f $q.status); return $null }
    if ($q.isRecordCountLimitExceeded) { Write-Warning 'An audit search hit the service record limit; the oldest or newest records in that window may be missing. Use a shorter -AiDays.' }
    try { $records = @(Get-GraphAll -Uri "$base/records?`$top=1000") } catch { throw "Reading the records of an audit search failed: $($_.Exception.Message)" }
    try { Invoke-Graph -Method DELETE -Uri $base | Out-Null } catch { Write-Verbose $_.Exception.Message }   # tidy up the saved search when the service allows it
    $records
}

# Agent activity records for the last -Days days: Copilot and agent interactions, agent responses and the Agent 365 operations.
# Ranges longer than -WindowDays are split into windows (the service limits how many records one search may return);
# the searches of up to three windows run side by side, because each one takes minutes on the service side.
function Get-AiActivityRecords {
    param([int]$Days = 30, [int]$WindowDays = 30, [int]$Parallel = 3, [scriptblock]$OnWait)
    $specs = @(
        @{ Tag = 'interactions'; RecordTypes = @('CopilotInteraction') },
        @{ Tag = 'responses';    RecordTypes = @('AISpanOutputs') },
        @{ Tag = 'operations';   Operations = @('AIInvokeAgent', 'AIExecuteTool', 'AIInferenceCall', 'AIGuardrail') }
    )
    $now = Get-Date; $all = @{}
    $windows = [int][Math]::Ceiling($Days / [double]$WindowDays)
    for ($first = 0; $first -lt $windows; $first += $Parallel) {
        $last = [Math]::Min($windows, $first + $Parallel) - 1
        if ($OnWait) { & $OnWait ("Searching the audit log (part {0}-{1} of {2}); the service needs a few minutes per search..." -f ($first + 1), ($last + 1), $windows) }
        $started = @(foreach ($w in $first..$last) {
            $end = $now.AddDays(-$w * $WindowDays); $start = $now.AddDays(-[Math]::Min($Days, ($w + 1) * $WindowDays))
            foreach ($s in $specs) {
                $name = 'Agent365-Bulk-Actions AI activity {0} {1:yyyyMMdd-HHmm} w{2}' -f $s.Tag, $now, ($w + 1)
                Start-AuditSearch -Name $name -Start $start -End $end -RecordTypes $s.RecordTypes -Operations $s.Operations
            }
        })
        foreach ($id in $started) {
            foreach ($rec in @(Complete-AuditSearch -Id $id -OnWait $OnWait)) { if ($rec -and $rec.id) { $all[[string]$rec.id] = $rec } }
        }
    }
    @($all.Values)
}
function ConvertTo-AiTime {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToLocalTime() }
    try { [datetimeoffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture).LocalDateTime } catch { $null }
}

function Limit-Text {
    param([string]$Text, [int]$Max = 160)
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t.Substring(0, $Max - 1) + '...' } else { $t }
}

# A readable name for a Power Platform connector or MCP server reference (the id carries escapes such as -2d for a dash).
function Get-ConnectorLabel {
    param([string]$Id, [string]$Name)
    $raw = if ($Id -match '/apis/([^/]+)') { $Matches[1] } else { $Name }
    # The operator rather than [regex]::Replace, which turns the script block into a delegate on every call (most of a record's cost).
    $raw = [string]$raw -creplace '-(2d|5f|2e|20)', { [string][char][Convert]::ToInt32($_.Groups[1].Value, 16) }
    $raw = $raw -replace '^shared_', '' -replace '_[0-9a-fA-F]{16,}$', ''
    if ($raw) { $raw } else { $Name }
}

# What an accessed resource is: a connector or MCP server, a protection verdict, a SharePoint or OneDrive file, a web page, or a web search.
function Get-AiResourceKind {
    param([object]$Resource)
    switch ($Resource.Type) {
        'Connector' { return 'Connector' }
        { $_ -in 'SecurityWebhook', 'JailBreak', 'IndirectAttack' } { return 'Protection' }
        'WebSearchQuery' { return 'WebSearch' }
    }
    if ($Resource.SiteUrl -match 'sharepoint\.com|onedrive') { return 'File' }
    if ($Resource.Type -in 'Text', 'Unknown', 'CITATION' -or $Resource.SiteUrl -match '^https?://') { return 'Web' }
    'Other'
}

# One audit record to one activity row: what happened, plus the risk signals found in it.
#   High:   a jailbreak attempt, an indirect prompt injection, or a tool call the runtime protection blocked.
#   Medium: a protection check that failed (the call was not evaluated), or a sensitivity-labelled file was read.
# The audit log keeps no prompt or response text (only message ids), apart from the text of a flagged jailbreak or injection.
function ConvertTo-AiActivity {
    param([object]$Record)
    $a = $Record.auditData
    $cd = $a.CopilotEventData
    $resources = @(foreach ($res in $cd.AccessedResources) { if ($res) { $res } })
    $signals = [System.Collections.Generic.List[object]]::new()
    # Each list keeps the first-seen order and its set drops repeats.
    $tools = [System.Collections.Generic.List[string]]::new(); $toolSet = [System.Collections.Generic.HashSet[string]]::new()
    $files = [System.Collections.Generic.List[string]]::new(); $fileSet = [System.Collections.Generic.HashSet[string]]::new()
    $web = [System.Collections.Generic.List[string]]::new(); $webSet = [System.Collections.Generic.HashSet[string]]::new()
    $search = $false
    foreach ($res in $resources) {
        switch ($res.Type) {
            'JailBreak'      { $signals.Add(@{ Name = 'Jailbreak attempt'; Risk = 'High'; Detail = Limit-Text $res.Action }) }
            'IndirectAttack' { $signals.Add(@{ Name = 'Indirect prompt injection'; Risk = 'High'; Detail = "via $($res.Name)" }) }
            'SecurityWebhook' {
                $why = [string]$res.Action
                $tool = if ($why -match 'Evaluated tool name: ([^,]+)') { $Matches[1] } else { '' }
                if ($tool) { $label = "$tool ($($res.Name))"; if ($toolSet.Add($label)) { $tools.Add($label) } }
                if ($res.Name -eq 'Block') {
                    $rule = if ($why -match 'blocked by "([^"]+)"') { $Matches[1] } else { 'runtime protection' }
                    $signals.Add(@{ Name = 'Runtime protection blocked'; Risk = 'High'; Detail = "$rule on $tool" })
                } elseif ($res.Name -eq 'Fail') {
                    $err = if ($why -match 'due to error \((\w+)') { $Matches[1] } else { 'error' }
                    $signals.Add(@{ Name = 'Protection check failed'; Risk = 'Medium'; Detail = "$err on $tool" })
                }
            }
        }
        switch (Get-AiResourceKind $res) {
            'Connector' { $label = Get-ConnectorLabel -Id $res.Id -Name $res.Name; if ($toolSet.Add($label)) { $tools.Add($label) } }
            'File'      { $name = [string]$res.Name; if ($fileSet.Add($name)) { $files.Add($name) } }
            'Web'       { $page = if ($res.Name) { [string]$res.Name } else { [string]$res.SiteUrl }; if ($webSet.Add($page)) { $web.Add($page) } }
            'WebSearch' { $search = $true }
        }
        if ($res.SensitivityLabelId) { $signals.Add(@{ Name = 'Labeled file accessed'; Risk = 'Medium'; Detail = [string]$res.Name }) }
    }
    $prompts = 0; $responses = 0; $flagged = $false
    foreach ($m in $cd.Messages) {
        if (-not $m) { continue }
        if ($m.isPrompt -eq $true) { $prompts++ } elseif ($m.isPrompt -eq $false) { $responses++ }
        if ($m.JailbreakDetected -eq $true) { $flagged = $true }
    }
    $high = $false; $jailbreak = $false
    foreach ($s in $signals) { if ($s.Risk -eq 'High') { $high = $true }; if ($s.Name -eq 'Jailbreak attempt') { $jailbreak = $true } }
    if ($flagged -and -not $jailbreak) { $signals.Add(@{ Name = 'Jailbreak attempt'; Risk = 'High'; Detail = '' }); $high = $true }
    $risk = if ($high) { 'High' } elseif ($signals.Count) { 'Medium' } else { 'None' }
    $signalNames = [System.Collections.Generic.List[string]]::new(); $nameSet = [System.Collections.Generic.HashSet[string]]::new()
    $details = [System.Collections.Generic.List[string]]::new(); $detailSet = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($s in $signals) {
        if ($nameSet.Add($s.Name)) { $signalNames.Add($s.Name) }
        if ($s.Detail) { $line = "$($s.Name): $($s.Detail)"; if ($detailSet.Add($line)) { $details.Add($line) } }
    }
    $op = [string]$Record.operation
    $kind = if ($op -eq 'CopilotInteraction') { 'Interaction' } elseif ($op -like 'AISpanOutput*') { 'Agent response' } else { $op }

    $parts = [System.Collections.Generic.List[string]]::new()
    if ($kind -eq 'Agent response') {
        $parts.Add($(if ($a.ErrorType) { "Reply failed: $($a.ErrorType)" } else { 'Reply sent' }))
    } else {
        if ($tools.Count) { $parts.Add('Tools: ' + ($tools.GetRange(0, [Math]::Min(4, $tools.Count)) -join ', ') + $(if ($tools.Count -gt 4) { " +$($tools.Count - 4)" } else { '' })) }
        if ($files.Count) { $parts.Add("Files: $($files.Count)") }
        if ($web.Count) { $parts.Add("Web pages: $($web.Count)") }
        if ($search) { $parts.Add('Web search') }
        if ($cd.TargetAgentName) { $parts.Add("Handed to $($cd.TargetAgentName)") }
        if (-not $parts.Count) { $parts.Add('Chat turn, no tools or files') }
    }
    $mt = @($cd.ModelTransparencyDetails)[0]
    [pscustomobject]@{
        Time = ConvertTo-AiTime $Record.createdDateTime; User = [string]$Record.userPrincipalName
        AgentName = [string]$a.AgentName; AgentGuid = [string]$a.AgentId; PlatformAgentId = [string]$a.PlatformAgentId
        App = $(if ($cd.AppHost) { [string]$cd.AppHost } elseif ($a.ChannelName) { [string]$a.ChannelName } else { [string]$a.Workload })
        Kind = $kind; Risk = $risk
        Summary = ($parts -join '; ')
        Signals = ($signalNames -join '; ')
        Detail = ($details -join ' | ')
        Tools = ($tools -join '; '); Files = ($files -join '; '); Web = ($web -join '; ')
        Model = $(if ($mt) { @(foreach ($v in $mt.ModelProviderName, $mt.ModelName) { if ($v) { $v } }) -join ' / ' } else { '' })
        Prompts = $prompts; Responses = $responses
        Conversation = $(if ($cd.ConversationId) { [string]$cd.ConversationId } else { [string]$a.ConversationId })
        RecordId = [string]$Record.id; TitleId = ''; Agent = ''
        Extra = [pscustomobject]@{
            Resources = $resources; Thread = [string]$cd.ThreadId; ClientIp = [string]$(if ($a.ClientIP) { $a.ClientIP } else { $Record.clientIp }); Region = [string]$a.ClientRegion
            License = [string]$cd.LicenseType; Plugin = (@(foreach ($p in $cd.AISystemPlugin) { if ($p) { "$($p.Name) $($p.Id)".Trim() } }) -join ', ')
            TargetAgent = [string]$cd.TargetAgentName; Operation = [string]$a.OperationName
            ErrorType = [string]$a.ErrorType; ErrorMessage = [string]$a.ErrorMessage; OutputMessageId = [string]$a.OutputMessageId; Channel = [string]$a.ChannelName
        }
    }
}

# The full picture of one activity row as Section / Item / Info lines, for the details pane.
function Get-AiActivityDetailRows {
    param([object]$Activity)
    $x = $Activity.Extra
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $add = { param($section, $item, $info) if ("$info" -ne '') { $rows.Add([pscustomobject]@{ Section = $section; Item = $item; Info = [string]$info }) } }
    & $add 'Event' 'Time' $(if ($Activity.Time) { $Activity.Time.ToString('yyyy-MM-dd HH:mm:ss') })
    & $add 'Event' 'User' $Activity.User
    & $add 'Event' 'Agent' $(if ($Activity.Agent) { $Activity.Agent } else { $Activity.AgentName })
    & $add 'Event' 'App' $Activity.App
    & $add 'Event' 'Type' $Activity.Kind
    & $add 'Event' 'Conversation' $Activity.Conversation
    & $add 'Event' 'Thread' $x.Thread
    & $add 'Event' 'Client' (@($x.ClientIp, $x.Region | Where-Object { $_ }) -join '  ')
    & $add 'Event' 'Record id' $Activity.RecordId
    & $add 'Model' 'Model' $Activity.Model
    & $add 'Model' 'Built-in plugin' $x.Plugin
    & $add 'Model' 'Licence' $x.License
    if ($Activity.Prompts -or $Activity.Responses) {
        & $add 'Messages' 'Count' ("{0} prompt(s), {1} response(s). The audit log keeps message ids only, not their text." -f $Activity.Prompts, $Activity.Responses)
    }
    & $add 'Agent to agent' 'Handed to' $x.TargetAgent
    if ($Activity.Kind -eq 'Agent response') {
        & $add 'Response' 'Channel' $x.Channel
        & $add 'Response' 'Step' $x.Operation
        & $add 'Response' 'Output message id' $x.OutputMessageId
        & $add 'Response' 'Error' (@($x.ErrorType, $x.ErrorMessage | Where-Object { $_ }) -join ': ')
    }
    foreach ($res in @($x.Resources)) {
        switch (Get-AiResourceKind $res) {
            'Connector' { & $add 'Tools and MCP' (Get-ConnectorLabel -Id $res.Id -Name $res.Name) $res.Action }
            'File'      { & $add 'Files' $res.Name ("{0}{1}  {2}" -f $res.Action, $(if ($res.SensitivityLabelId) { '  (labeled)' } else { '' }), $res.SiteUrl) }
            'Web'       { & $add 'Web' $(if ($res.Name) { $res.Name } else { $res.Type }) $res.SiteUrl }
            'WebSearch' { & $add 'Web' 'Web search' 'The agent searched the web.' }
            'Protection' {
                switch ($res.Type) {
                    'JailBreak'      { & $add 'Protection' 'Jailbreak attempt' (Limit-Text $res.Action 1200) }
                    'IndirectAttack' { & $add 'Protection' "Indirect prompt injection via $($res.Name)" (Limit-Text $res.Action 1200) }
                    default {
                        $why = ([string]$res.Action -replace 'Fail close configuration is set to: \w+,?\s*', '' -replace 'Webhook execution duration: (\d+)', '($1 ms)').Trim()
                        & $add 'Protection' ("Tool check: {0}" -f $res.Name) $why
                    }
                }
            }
        }
    }
    $rows.ToArray()
}

# Defender's identifiers for each agent (its own id, the bot id, the Entra and observability ids, the source id) to its catalog id.
function New-AiAgentIndex {
    param([hashtable]$InfoTable)
    $idx = @{}
    foreach ($kv in $InfoTable.GetEnumerator()) {
        foreach ($k in @($kv.Value.AgentKeys)) {
            $key = ([string]$k).ToLowerInvariant()
            if (-not $key) { continue }
            $idx[$key] = $kv.Key
            $tail = $key.Split('_')[-1]
            if ($tail -ne $key -and -not $idx.ContainsKey($tail)) { $idx[$tail] = $kv.Key }
        }
    }
    $idx
}

function Resolve-AiActivityAgent {
    param([object]$Activity, [hashtable]$Index)
    foreach ($k in @($Activity.AgentGuid, $Activity.PlatformAgentId, ($Activity.PlatformAgentId -split '_')[-1])) {
        $key = ([string]$k).ToLowerInvariant()
        if ($key -and $Index.ContainsKey($key)) { return $Index[$key] }
    }
    ''
}

# Per-agent totals over a set of activity rows (rows with no catalog agent are skipped).
function Get-AiActivitySummary {
    param([object[]]$Activities, [hashtable]$NameById = @{})
    $Activities | Where-Object { $_.TitleId } | Group-Object TitleId | ForEach-Object {
        $rows = @($_.Group)
        $high = 0; $med = 0; $responses = 0; $last = $null
        $users = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($r in $rows) {
            if ($r.Risk -eq 'High') { $high++ } elseif ($r.Risk -eq 'Medium') { $med++ }
            if ($r.Kind -eq 'Agent response') { $responses++ }
            if ($r.User) { [void]$users.Add([string]$r.User) }
            if ($null -ne $r.Time -and ($null -eq $last -or $r.Time -gt $last)) { $last = $r.Time }
        }
        $top = @($rows | ForEach-Object { $_.Signals -split '; ' } | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
        [pscustomobject]@{
            TitleId = $_.Name; Agent = $(if ($NameById.ContainsKey($_.Name)) { $NameById[$_.Name] } else { $rows[0].AgentName })
            Interactions = $rows.Count - $responses; Responses = $responses; Users = $users.Count; LastActivity = $last
            High = $high; Medium = $med; Risk = $(if ($high) { 'High' } elseif ($med) { 'Medium' } else { 'None' }); TopSignals = $top
        }
    } | Sort-Object @{ e = { -(Get-SevRank $_.Risk) } }, @{ e = 'High'; Descending = $true }, @{ e = 'Interactions'; Descending = $true }
}

# Everything the CLI and the GUI need, read once and reused: activity rows (each tied to a catalog agent when possible).
function Get-AiActivityData {
    param([int]$Days = 30, [hashtable]$InfoTable, [object[]]$Packages = @(), [scriptblock]$OnWait, [switch]$Refresh)
    $c = $script:AiActivityCache
    if (-not $Refresh -and $c -and $c.Days -ge $Days -and ((Get-Date) - $c.At).TotalMinutes -lt 30) { return $c }
    if (-not $InfoTable) { $InfoTable = Get-AgentInfoTable }
    $records = @(Get-AiActivityRecords -Days $Days -OnWait $OnWait)
    $idx = New-AiAgentIndex -InfoTable $InfoTable
    $names = @{}; foreach ($p in $Packages) { $names[[string]$p.id] = [string]$p.displayName }
    # A record with neither agent id can never be tied to an agent and is shown nowhere, so it is not converted.
    # The unmapped count is of records that do carry an agent id.
    $rows = @(foreach ($rec in $records) { if ([string]$rec.auditData.AgentId -or [string]$rec.auditData.PlatformAgentId) { ConvertTo-AiActivity $rec } })
    $unmapped = 0
    foreach ($r in $rows) {
        $r.TitleId = Resolve-AiActivityAgent -Activity $r -Index $idx
        $r.Agent = if ($r.TitleId -and $names.ContainsKey($r.TitleId)) { $names[$r.TitleId] } else { $r.AgentName }
        if (-not $r.TitleId -and $r.AgentGuid) { $unmapped++ }
    }
    $script:AiActivityCache = [pscustomobject]@{
        Days = $Days; At = Get-Date; Activities = $rows; Names = $names; Unmapped = $unmapped
    }
    $script:AiActivityCache
}

# An undo log is a plain file anyone can edit, so before its rows drive writes their ids are checked. Why a row cannot be
# undone, or nothing when it can: agents must be in the catalog, Entra ids must be GUIDs, an identity must be the agent's own,
# values must be ones the tool writes, and a rule must be one the tool made.
function Get-UndoRowProblem {
    param([object]$Row, [hashtable]$PackageById)
    $action = [string]$Row.Action
    $pkg = if ($Row.Id) { $PackageById[[string]$Row.Id] }
    if ($action -in 'block', 'unblock', 'reassign', 'restrict', 'confirmcompromised', 'addsponsor', 'addowner' -and -not $pkg) { return 'the agent is not in the catalog' }
    $ids = switch ($action) {
        'reassign' { 'WasOwner' }
        { $_ -in 'addsponsor', 'addowner' } { 'IdentityId', 'UserId' }
        'confirmcompromised' { 'IdentityId' }
        { $_ -in 'blockmcp', 'unblockmcp' } { 'IdentityId', 'ResourceAppId' }
        { $_ -in 'revokemcpscope', 'grantmcpscope' } { 'ClientId', 'ResourceId', 'ResourceAppId' }
        { $_ -in 'revokemcpinherit', 'grantmcpinherit' } { 'BlueprintAppId', 'BlueprintObjectId', 'ResourceAppId' }
    }
    foreach ($f in @($ids)) { if ([string]$Row.$f -notmatch $script:GuidPattern) { return "$f is not an Entra id" } }
    if ($action -in 'confirmcompromised', 'addsponsor', 'addowner' -and [string]$Row.IdentityId -ne [string]$pkg.agentIdentityId) { return "the identity is not this agent's" }
    if ($action -eq 'restrict') {
        if ([string]$Row.WasAvailableTo -notin 'allowedForAll', 'allowedForSome', 'allowedForNone') { return 'the access to restore is not one the tool writes' }
        if ([string]$Row.WasDeployedTo -notin '', 'acquiredForAll', 'acquiredForSome', 'acquiredForNone') { return 'the deployment to restore is not one the tool writes' }
        try { $refs = @(foreach ($f in 'WasAllowed', 'WasAcquire') { if ($Row.$f) { ConvertFrom-Json ([string]$Row.$f) } }) } catch { return 'the users and groups to restore cannot be read' }
        if (@($refs | Where-Object { $_ -and [string]$_.resourceId -notmatch $script:GuidPattern }).Count) { return 'the users and groups to restore are not Entra ids' }
    }
    if ($action -in 'blockmcp', 'unblockmcp') {
        if (@(([string]$Row.AgentUserIds).Split(';', [StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $_ -notmatch $script:GuidPattern }).Count) { return 'AgentUserIds holds something other than Entra ids' }
        if ([string]$Row.WasMode -notin '', 'On', 'Report-only') { return 'WasMode is not a block mode' }
    }
    if ($action -in 'revokemcpscope', 'grantmcpscope') {
        if (-not (Test-OneMcpScope ([string]$Row.Scope))) { return 'Scope is not exactly one MCP scope' }
        if ([string]$Row.ConsentType -notin 'AllPrincipals', 'Principal') { return 'ConsentType is not one Entra uses' }
        if ([string]$Row.ConsentType -eq 'Principal' -and [string]$Row.PrincipalId -notmatch $script:GuidPattern) { return 'PrincipalId is not an Entra id' }
        if ([string]$Row.ConsentType -eq 'AllPrincipals' -and [string]$Row.PrincipalId) { return 'a grant for every user names a principal' }
        if ([string]$Row.GrantId -and [string]$Row.GrantId -notmatch $script:GrantIdPattern) { return 'GrantId is not a grant id' }
        if ([string]$Row.ClientKind -notin 'identity', 'blueprint') { return 'ClientKind is not an agent identity or blueprint' }
        if ([string]$Row.Created -notin 'True', 'False' -or [string]$Row.Deleted -notin 'True', 'False') { return 'Created or Deleted is not true or false' }
        # A deleted grant is created again from ScopeBefore, so it may hold MCP scopes only.
        $before = @(([string]$Row.ScopeBefore).Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
        if ($action -eq 'revokemcpscope' -and [string]$Row.Deleted -eq 'True' -and @(Get-McpScopes ([string]$Row.ScopeBefore)).Count -ne $before.Count) { return 'ScopeBefore holds a permission that is not an MCP scope' }
    }
    if ($action -in 'revokemcpinherit', 'grantmcpinherit') {
        if (-not (Test-OneMcpScope ([string]$Row.Scope))) { return 'Scope is not exactly one MCP scope' }
        $before = ConvertFrom-InheritPatternJson ([string]$Row.PatternBefore); $after = ConvertFrom-InheritPatternJson ([string]$Row.PatternAfter)
        if (-not $before -or -not $after) { return 'PatternBefore or PatternAfter is not an inheritance the tool writes' }
        if (-not (Test-InheritChangeShape -Before $before -After $after -Scope ([string]$Row.Scope) -Removed:($action -eq 'revokemcpinherit'))) { return 'PatternBefore and PatternAfter differ by more than that MCP scope' }
    }
    if ($action -eq 'blocklocalagent' -and [string]$Row.RuleId -notlike "$script:BlockRulePrefix*") { return 'the rule was not made by this tool' }
}

# The undoable rows of a log that pass Get-UndoRowProblem, named from the catalog rather than from the file.
function Select-UndoRows {
    param([object[]]$Rows, [hashtable]$PackageById)
    $undoable = 'block', 'unblock', 'reassign', 'restrict', 'addsponsor', 'addowner', 'confirmcompromised', 'blocklocalagent', 'blockmcp', 'unblockmcp', 'revokemcpscope', 'grantmcpscope', 'revokemcpinherit', 'grantmcpinherit'
    foreach ($r in @($Rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -in $undoable })) {
        $problem = Get-UndoRowProblem -Row $r -PackageById $PackageById
        if ($problem) {
            $name = @($r.DisplayName, $r.Agent, $r.Tool, $r.Id | Where-Object { $_ })[0]
            Write-Warning ("Undo leaves out the {0} row for '{1}': {2}." -f $r.Action, $name, $problem); continue
        }
        if ($r.Id -and $PackageById.ContainsKey([string]$r.Id) -and $r.PSObject.Properties['DisplayName']) { $r.DisplayName = $PackageById[[string]$r.Id].displayName }
        $r
    }
}

# The MCP undo items Entra confirms: the subject is an agent identity or blueprint, every user an agent user and the resource
# an MCP server. A log edited to name people or other applications is refused.
function Select-McpUndoItems {
    param([object[]]$Items)
    # A log with no MCP rows passes $null, which @() would turn into one empty item.
    $items = @($Items | Where-Object { $_ })
    if ($items.Count -eq 0) { return }
    $subjects = @($items | ForEach-Object { [string]$_.IdentityId } | Get-Distinct)
    $res = Invoke-GraphBatch -Version beta -Requests @($subjects | ForEach-Object { @{ id = $_; method = 'GET'; url = "/servicePrincipals/$_`?`$select=id" } }) -Activity 'Checking the agents in the log'
    $agentUsers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($list in @((Get-AgentUserIdsByIdentity).Values)) { foreach ($u in @($list)) { [void]$agentUsers.Add([string]$u) } }
    $servers = @{}
    foreach ($app in @($items | ForEach-Object { [string]$_.ResourceAppId } | Get-Distinct)) {
        $sp = @((Invoke-Graph -Uri ("https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '{0}'&`$select=appId,oauth2PermissionScopes" -f $app)).value)[0]
        $servers[$app] = ($app -eq $script:AgentToolsAppId) -or ($sp -and @($sp.oauth2PermissionScopes | ForEach-Object { $_.value }) -contains 'Tools.ListInvoke.All')
    }
    foreach ($it in $items) {
        $r = $res[[string]$it.IdentityId]
        $type = if ($r -and $r.Status -eq 200) { [string]$r.Body.'@odata.type' } else { '' }
        $why = if ($type -notmatch 'agentIdentity(BlueprintPrincipal)?$') { 'the subject is not an agent identity or blueprint' }
               elseif (@($it.AgentUserIds | Where-Object { -not $agentUsers.Contains([string]$_) }).Count) { 'a user in it is not an agent user' }
               elseif (-not $servers[[string]$it.ResourceAppId]) { 'the resource is not an MCP server' }
        if ($why) { Write-Warning ("Undo leaves out {0} / {1}: {2}." -f $it.Agent, $it.Server, $why); continue }
        $it
    }
}
# A cell Excel would read as a formula (it starts with = + - @, a tab or a carriage return) gets a leading apostrophe, so names
# and titles that come from the tenant cannot run as formulas when an export is opened. Plain negative numbers are left alone.
function Protect-CsvCell {
    param([object]$Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]' -and $Value -notmatch '^-?\d+(\.\d+)?$' -and $Value -ne '-') { return "'$Value" }
    $Value
}

# Rows ready for Export-Csv: the columns of every row, since rows of different actions can share one file, and safe cells.
function ConvertTo-CsvRows {
    param([object[]]$Rows)
    $columns = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in $Rows) { foreach ($prop in $r.PSObject.Properties) { if ($seen.Add($prop.Name)) { $columns.Add($prop.Name) } } }
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($c in $columns) { $o[$c] = Protect-CsvCell $r.$c }
        [pscustomobject]$o
    }
}

# Save rows as JSON when the path ends in .json, otherwise as CSV with safe cells. AsArray writes a JSON array even for one row.
function Export-Rows {
    param([object[]]$Rows, [string]$Path, [int]$Depth = 2, [switch]$AsArray)
    if ($Path -match '\.json$') { $Rows | ConvertTo-Json -Depth $Depth -AsArray:$AsArray | Set-Content -LiteralPath $Path -Encoding utf8 }
    else { ConvertTo-CsvRows @($Rows) | Export-Csv -LiteralPath $Path -Encoding utf8 }
}

# Save the per-agent results (and the state each agent had before the run) as CSV or JSON. A run that writes the same file
# more than once adds to it, so every change the run made stays undoable from one log.
$script:LogsWritten = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
function Export-ActionLog {
    param([object[]]$Records)
    if (-not $OutFile -or $Records.Count -eq 0) { return }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    $json = $path -match '\.json$'
    $all = @($Records)
    if ($script:LogsWritten.Contains($path) -and (Test-Path -LiteralPath $path)) {
        $earlier = if ($json) { @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json) } else { @(Import-Csv -LiteralPath $path) }
        $all = @($earlier) + $all
    }
    Export-Rows -Rows $all -Path $path -Depth 3 -AsArray
    [void]$script:LogsWritten.Add($path)
    Write-Host "Result log: $OutFile" -ForegroundColor Cyan
}

# Enable or disable the Entra agent identity behind a package (containment that also stops runtime sign-in).
function Set-AgentIdentityState {
    param([string]$AgentIdentityId, [bool]$Enabled)
    Invoke-Graph -Method PATCH -Uri "https://graph.microsoft.com/beta/servicePrincipals/$AgentIdentityId/microsoft.graph.agentIdentity" `
        -Body (@{ accountEnabled = $Enabled } | ConvertTo-Json) -ContentType 'application/json' | Out-Null
}

# Blocking a package that has an Agent ID makes the platform disable that identity a few seconds later
# (and unblock re-enables it). Wait for that, record what happened, and only call the identity API
# ourselves for agents the platform left in the wrong state.
function Confirm-AgentIdentityState {
    param([object[]]$Records, [hashtable]$PackageById, [bool]$WantDisabled, [int]$WaitSeconds = 30)
    $pending = @($Records | Where-Object { $_.Result -eq 'Done' -and $PackageById[$_.Id].agentIdentityId })
    if ($pending.Count -eq 0) { return }
    $wantEnabled = -not $WantDisabled
    $tries = [Math]::Max(1, [Math]::Ceiling($WaitSeconds / 3))
    for ($try = 1; $pending.Count -gt 0; $try++) {
        $still = [System.Collections.Generic.List[object]]::new()
        $states = Get-AgentIdentityStateMap -AgentIdentityIds @($pending | ForEach-Object { $PackageById[$_.Id].agentIdentityId })
        foreach ($rec in $pending) {
            $state = $states[[string]$PackageById[$rec.Id].agentIdentityId]
            if ($state -eq $wantEnabled) { $rec.Identity = if ($WantDisabled) { 'Disabled (by platform)' } else { 'Enabled (by platform)' } }
            elseif ($null -eq $state) { $rec.Identity = 'Unreadable' }
            else { $still.Add($rec) }
        }
        $pending = @($still)
        if ($pending.Count -eq 0 -or $try -ge $tries) { break }
        Wait-Responsive 3
    }
    foreach ($rec in $pending) {
        try {
            Set-AgentIdentityState -AgentIdentityId $PackageById[$rec.Id].agentIdentityId -Enabled $wantEnabled
            $rec.Identity = if ($WantDisabled) { 'Disabled (by tool)' } else { 'Enabled (by tool)' }
        } catch {
            $rec.Identity = 'Failed'; $rec.Error = ($rec.Error + ' identity: ' + $_.Exception.Message).Trim()
        }
    }
}

# Apply block/unblock to each package; skip ones already in the target state, keep going on
# error, then summarize. Honours -WhatIf and records the outcome per package. With
# -DisableIdentity the agent's Entra identity is disabled on block and re-enabled on unblock.
function Invoke-PackageAction {
    param([object[]]$Packages, [ValidateSet('block', 'unblock')][string]$Action, [switch]$PassThru)
    if (-not $Packages -or $Packages.Count -eq 0) { Write-Host 'Nothing selected.'; return }

    $want = ($Action -eq 'block')
    $who = (Get-MgContext).Account
    $verb = $Action.Substring(0,1).ToUpper() + $Action.Substring(1)
    Write-Host ("`n{0} {1} package(s):" -f $verb, $Packages.Count) -ForegroundColor Cyan
    $log = New-Object 'System.Collections.Generic.List[object]'; $ok = 0; $skip = 0; $fail = 0
    [double]$pace = 0; $n = 0
    foreach ($p in $Packages) {
        $n++
        if ($Packages.Count -gt 50 -and $n % 25 -eq 0) {
            Write-Progress -Activity ("{0} agents" -f $verb) -Status ("{0} of {1}" -f $n, $Packages.Count) -PercentComplete (100 * $n / $Packages.Count)
        }
        $rec = [ordered]@{
            Timestamp = (Get-LogTimestamp); Operator = $who; Action = $Action
            Id = $p.id; DisplayName = $p.displayName; WasBlocked = $p.isBlocked; Result = ''; Identity = ''; Error = ''
        }
        if ($null -ne $p.isBlocked -and [bool]$p.isBlocked -eq $want) {
            Write-Host ("  SKIP {0}  ({1}) already {2}ed" -f $p.displayName, $p.id, $Action) -ForegroundColor DarkGray
            $rec.Result = 'Skipped'; $skip++
        } elseif (-not (Test-Proceed ("{0} ({1})" -f $p.displayName, $p.id) $verb)) {
            $rec.Result = 'WhatIf'
        } else {
            # The package service rate-limits writes too: back off after a throttle, ease off again when calls are clean.
            if ($pace -gt 0) { Wait-Responsive $pace }
            $hitsBefore = Get-ThrottleHits
            try {
                Invoke-Graph -Method POST -Uri "$BaseBeta/$($p.id)/$Action" | Out-Null
                Write-Host ("  OK   {0}  ({1})" -f $p.displayName, $p.id) -ForegroundColor Green
                $rec.Result = 'Done'; $ok++
            } catch {
                Write-Host ("  FAIL {0}  ({1}) -> {2}" -f $p.displayName, $p.id, $_.Exception.Message) -ForegroundColor Red
                $rec.Result = 'Failed'; $rec.Error = $_.Exception.Message; $fail++
            }
            $pace = if ((Get-ThrottleHits) -gt $hitsBefore) { [Math]::Min([Math]::Max($pace * 2, 0.5), 3) } else { [Math]::Max(0.0, $pace * 0.8) }
        }
        $log.Add([pscustomobject]$rec)
    }
    if ($Packages.Count -gt 50) { Write-Progress -Activity ("{0} agents" -f $verb) -Completed }
    if ($DisableIdentity) {
        $byId = @{}; foreach ($p in $Packages) { $byId[$p.id] = $p }
        Confirm-AgentIdentityState -Records $log -PackageById $byId -WantDisabled $want
        foreach ($r in ($log | Where-Object { $_.Identity })) { Write-Host ("  identity {0}: {1}" -f $r.Identity.ToLowerInvariant(), $r.DisplayName) -ForegroundColor DarkGreen }
    }
    Write-Host ("Done: {0} {1}ed, {2} skipped, {3} failed." -f $ok, $Action, $skip, $fail) -ForegroundColor Cyan
    Export-ActionLog -Records $log
    if ($PassThru) { $log }
}

# Usage figures live only on the per-package detail call, so fetch them for the targets, not the whole catalog.
function Add-PackageUsage {
    param([object[]]$Packages)
    $map = Get-PackageDetailMap -Ids @($Packages | ForEach-Object { $_.id })
    foreach ($p in $Packages) {
        $d = $map[$p.id]
        if (-not $d) { continue }
        $p | Add-Member -NotePropertyName ActiveUsers -NotePropertyValue $d.activeUsers -Force
        $p | Add-Member -NotePropertyName Sessions    -NotePropertyValue $d.totalSessions -Force
        $p | Add-Member -NotePropertyName LastUsed    -NotePropertyValue $(if ($d.lastUsedDateTime) { ([datetimeoffset]$d.lastUsedDateTime).ToString('yyyy-MM-dd') } else { 'never' }) -Force
    }
}
# Preview of the targets with their blast radius (who would lose the agent).
function Show-ImpactPreview {
    param([object[]]$Packages)
    Add-PackageUsage $Packages
    $Packages | Select-Object displayName, id, isBlocked, ActiveUsers, Sessions, LastUsed | Format-Table -AutoSize | Out-Host
}

# Blocked agents that have stayed blocked at least MinDays days. The block date comes from this
# tool's own logs and, for the last ~30 days, from the BlockedAgent/UnblockedAgent audit events.
function Get-DeleteCandidates {
    param([int]$MinDays, [string[]]$HistoryPaths, [switch]$IncludeUnknown,
          [string]$LogDir = (Join-Path $env:LOCALAPPDATA 'Agent365-Bulk-Actions\logs'), [object[]]$Packages)
    $files = @()
    foreach ($p in @($LogDir) + @($HistoryPaths)) {
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
        $item = Get-Item -LiteralPath $p
        $files += if ($item.PSIsContainer) { @(Get-ChildItem -LiteralPath $p -File | Where-Object { $_.Extension -in '.csv', '.json' }) } else { $item }
    }
    $events = New-Object 'System.Collections.Generic.List[object]'
    foreach ($file in ($files | Sort-Object FullName -Unique)) {
        $rows = if ($file.Extension -eq '.json') { @(Get-Content -Raw -LiteralPath $file.FullName | ConvertFrom-Json) } else { @(Import-Csv -LiteralPath $file.FullName) }
        foreach ($r in $rows) {
            if ($r.Result -eq 'Done' -and $r.Action -in 'block', 'unblock' -and $r.Id -and $r.Timestamp) {
                $events.Add([pscustomobject]@{ Id = $r.Id; At = [datetimeoffset]$r.Timestamp; Action = $r.Action; Source = 'kit log' })
            }
        }
    }
    try {
        $audit = Get-HuntingCached 'blocked' {
            Invoke-HuntingQuery -Hint 'Audit events unavailable; relying on kit logs.' -Query ('CloudAppEvents | where Timestamp > ago(30d) and ActionType in ("BlockedAgent", "UnblockedAgent")' +
                ' | extend d = todynamic(RawEventData) | project Timestamp, ActionType, AgentId = tostring(d.AgentId)') }
        foreach ($a in $audit) {
            $events.Add([pscustomobject]@{ Id = [string]$a.AgentId; At = [datetimeoffset]$a.Timestamp; Action = $(if ($a.ActionType -eq 'BlockedAgent') { 'block' } else { 'unblock' }); Source = 'audit' })
        }
    } catch { Write-Warning $_.Exception.Message }

    $latest = @{}
    foreach ($e in ($events | Sort-Object At)) { $latest[$e.Id.ToLowerInvariant()] = $e }
    $now = [datetimeoffset]::UtcNow
    $out = foreach ($p in (Select-PackageSet -Packages $Packages -Supplied:$PSBoundParameters.ContainsKey('Packages') | Where-Object { $_.isBlocked })) {
        $e = $latest[$p.id.ToLowerInvariant()]
        $since = if ($e -and $e.Action -eq 'block') { $e.At } else { $null }
        $days = if ($since) { [int]($now - $since).TotalDays } else { $null }
        if (($null -ne $days -and $days -ge $MinDays) -or ($null -eq $days -and $IncludeUnknown)) {
            [pscustomobject]@{
                Agent = $p.displayName; Id = $p.id; Platform = (Get-PlatformLabel $p $null)
                BlockedSince = $(if ($since) { $since.ToString('yyyy-MM-dd') } else { 'unknown' }); DaysBlocked = $days
                Evidence = $(if ($e) { $e.Source } else { 'none' })
                DeleteVia = $(if ($p.platform -match 'Copilot Studio') { 'Admin center, or Power Platform API' } else { 'Admin center' })
            }
        }
    }
    @($out | Sort-Object @{ e = { $null -eq $_.DaysBlocked } }, @{ e = { $_.DaysBlocked }; Descending = $true })
}
# ---------------------------------------------------------------------------------------------
# Graphical console (-Gui): WPF window over the same catalog, stale, risky, block and unblock logic.
# ---------------------------------------------------------------------------------------------
$GuiXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Agent 365 Bulk Actions" Width="1500" Height="880" MinWidth="1320" MinHeight="620"
        WindowStartupLocation="CenterScreen" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13"
        UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
    <SolidColorBrush x:Key="Ink" Color="#1F2937"/>
    <SolidColorBrush x:Key="Muted" Color="#6B7280"/>
    <SolidColorBrush x:Key="Line" Color="#E5E7EB"/>

    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="{StaticResource Ink}"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#D1D5DB"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="16,8"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.88"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.72"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#C42B1C"/><Setter Property="BorderBrush" Value="#C42B1C"/><Setter Property="Foreground" Value="White"/>
    </Style>
    <Style x:Key="BtnGood" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#107C41"/><Setter Property="BorderBrush" Value="#107C41"/><Setter Property="Foreground" Value="White"/>
    </Style>
    <Style x:Key="BtnAccent" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#0F6CBD"/><Setter Property="BorderBrush" Value="#0F6CBD"/><Setter Property="Foreground" Value="White"/>
    </Style>
    <Style x:Key="BtnLink" TargetType="Button">
      <Setter Property="Foreground" Value="#0F6CBD"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <TextBlock x:Name="t" Text="{TemplateBinding Content}" Foreground="{TemplateBinding Foreground}" Padding="4,2"/>
            <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="t" Property="TextDecorations" Value="Underline"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="ColFilter" TargetType="Button">
      <Setter Property="Foreground" Value="#9CA3AF"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="Transparent" CornerRadius="4" Padding="5,1" Margin="6,0,0,0">
              <TextBlock Text="{TemplateBinding Content}" Foreground="{TemplateBinding Foreground}" FontSize="11" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#E5E7EB"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Seg" TargetType="RadioButton">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="bd" Background="Transparent" CornerRadius="5" Padding="14,6" Margin="2">
              <TextBlock x:Name="tx" Text="{TemplateBinding Content}" Foreground="#4B5563" FontWeight="SemiBold"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="bd" Property="Background" Value="White"/>
                <Setter TargetName="tx" Property="Foreground" Value="#0F6CBD"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#ECEEF1"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="TextBox">
      <Setter Property="Padding" Value="10,7"/><Setter Property="BorderBrush" Value="#D1D5DB"/><Setter Property="VerticalContentAlignment" Value="Center"/>
    </Style>
    <Style TargetType="ComboBox"><Setter Property="Padding" Value="8,5"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>

    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#F9FAFB"/><Setter Property="Foreground" Value="#4B5563"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="12,10"/><Setter Property="BorderBrush" Value="#E5E7EB"/><Setter Property="BorderThickness" Value="0,0,0,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/><Setter Property="Padding" Value="12,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Background" Value="White"/><Setter Property="MinHeight" Value="40"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#F3F8FD"/></Trigger>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="#E6F0FA"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Cell" TargetType="TextBlock">
      <Setter Property="TextTrimming" Value="CharacterEllipsis"/>
      <Setter Property="ToolTip" Value="{Binding Text, RelativeSource={RelativeSource Self}}"/>
      <Style.Triggers><Trigger Property="Text" Value=""><Setter Property="ToolTip" Value="{x:Null}"/></Trigger></Style.Triggers>
    </Style>
    <Style x:Key="Pill" TargetType="Border">
      <Setter Property="CornerRadius" Value="10"/><Setter Property="Padding" Value="10,2"/><Setter Property="HorizontalAlignment" Value="Left"/>
    </Style>
    <!-- the shell: navigation like the Agent 365 portal, and the cards on Home and All agents -->
    <Style x:Key="NavIcon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe MDL2 Assets"/><Setter Property="FontSize" Value="15"/><Setter Property="Width" Value="24"/>
      <Setter Property="Margin" Value="0,0,10,0"/><Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Nav" TargetType="RadioButton">
      <Setter Property="GroupName" Value="nav"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Foreground" Value="{StaticResource Ink}"/><Setter Property="Padding" Value="14,9"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Grid x:Name="bg" Background="Transparent" Margin="6,1">
              <Border x:Name="bar" Width="3" HorizontalAlignment="Left" Background="#0F6CBD" CornerRadius="2" Margin="0,8" Visibility="Hidden"/>
              <ContentPresenter Margin="{TemplateBinding Padding}" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bg" Property="Background" Value="#F0F0F0"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="bar" Property="Visibility" Value="Visible"/><Setter TargetName="bg" Property="Background" Value="#EBEBEB"/><Setter Property="FontWeight" Value="SemiBold"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="NavChild" TargetType="RadioButton" BasedOn="{StaticResource Nav}"><Setter Property="Padding" Value="48,8,14,8"/></Style>
    <Style x:Key="NavGroup" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Foreground" Value="{StaticResource Ink}"/><Setter Property="Padding" Value="14,9"/><Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bg" Background="Transparent" Margin="6,1" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bg" Property="Background" Value="#F0F0F0"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="HomeCard" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Width" Value="236"/><Setter Property="Margin" Value="0,0,14,14"/><Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="8" Padding="16,12">
              <ContentPresenter/>
            </Border>
            <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="#0F6CBD"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="16,8"/><Setter Property="Margin" Value="12,0,0,0"/><Setter Property="MinWidth" Value="130"/>
    </Style>
    <Style x:Key="CardLabel" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource Muted}"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
    <Style x:Key="CardValue" TargetType="TextBlock"><Setter Property="FontSize" Value="24"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="{StaticResource Ink}"/><Setter Property="Margin" Value="0,2,0,2"/></Style>
    <Style x:Key="CardSub" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource Muted}"/><Setter Property="FontSize" Value="12"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>

    <!-- top bar -->
    <Border Grid.Row="0" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,0,0,1" Padding="20,10">
      <Grid>
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="Agent 365 Bulk Actions" FontSize="16" FontWeight="SemiBold" Foreground="{StaticResource Ink}" VerticalAlignment="Center"/>
          <TextBlock x:Name="Account" Foreground="{StaticResource Muted}" Margin="18,0,0,0" VerticalAlignment="Center"/>
        </StackPanel>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center">
          <Button x:Name="BtnNewVersion" Content="New version available" Style="{StaticResource Btn}" Foreground="#B45309" Padding="12,6" Margin="0,0,14,0" Visibility="Collapsed" ToolTip="This copy is not the latest version of the tool. Opens the download page on GitHub."/>
          <TextBlock x:Name="ScopeText" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="0,0,14,0" ToolTip="The pages other than All agents cover the agents ticked there, or every agent when none is ticked."/>
          <Button x:Name="BtnRefresh" Content="Refresh catalog" Style="{StaticResource Btn}" Padding="12,6" ToolTip="Read the agent catalog again. Pages that have read data read it again when you next open them."/>
        </StackPanel>
      </Grid>
    </Border>

    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions><ColumnDefinition Width="216"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>

      <!-- navigation, grouped like the Agent 365 portal -->
      <Border Background="#FAFAFA" BorderBrush="{StaticResource Line}" BorderThickness="0,0,1,0">
        <ScrollViewer VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="0,10,0,10">
            <RadioButton x:Name="NavHome" Style="{StaticResource Nav}" Tag="home"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource NavIcon}" Text="&#xE80F;"/><TextBlock Text="Home"/></StackPanel></RadioButton>
            <Button x:Name="NavAgentsGroup" Style="{StaticResource NavGroup}" Tag="AgentsKids">
              <DockPanel><TextBlock x:Name="AgentsChevron" DockPanel.Dock="Right" FontFamily="Segoe MDL2 Assets" FontSize="10" VerticalAlignment="Center" Text="&#xE70E;"/>
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource NavIcon}" Text="&#xE99A;"/><TextBlock Text="Agents"/></StackPanel></DockPanel>
            </Button>
            <StackPanel x:Name="AgentsKids">
              <RadioButton x:Name="NavAgents" Style="{StaticResource NavChild}" Tag="agents" Content="All agents" IsChecked="True"/>
              <RadioButton x:Name="NavShadow" Style="{StaticResource NavChild}" Tag="shadow" Content="Shadow AI" ToolTip="Local AI agents and shadow AI on devices onboarded to Microsoft Defender for Endpoint"/>
              <RadioButton x:Name="NavTools" Style="{StaticResource NavChild}" Tag="tools" Content="Tools" ToolTip="Which MCP servers each agent may reach, sets up and calls, and a per-agent block"/>
            </StackPanel>
            <RadioButton x:Name="NavUsers" Style="{StaticResource Nav}" Tag="users" ToolTip="Who uses which agent, and whether each user has an Agent 365 or E7 license"><StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource NavIcon}" Text="&#xE716;"/><TextBlock Text="Users"/></StackPanel></RadioButton>
            <Button x:Name="NavSecurityGroup" Style="{StaticResource NavGroup}" Tag="SecurityKids">
              <DockPanel><TextBlock x:Name="SecurityChevron" DockPanel.Dock="Right" FontFamily="Segoe MDL2 Assets" FontSize="10" VerticalAlignment="Center" Text="&#xE70E;"/>
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource NavIcon}" Text="&#xEA18;"/><TextBlock Text="Security"/></StackPanel></DockPanel>
            </Button>
            <StackPanel x:Name="SecurityKids">
              <RadioButton x:Name="NavAlerts" Style="{StaticResource NavChild}" Tag="alerts" Content="Alerts" ToolTip="Defender XDR alerts that concern agents, with response actions"/>
              <RadioButton x:Name="NavHunting" Style="{StaticResource NavChild}" Tag="hunting" Content="Hunting" ToolTip="Built-in Advanced Hunting queries about agents, ready to run and to change"/>
              <RadioButton x:Name="NavPurview" Style="{StaticResource NavChild}" Tag="purview" Content="Purview audit" ToolTip="AI activity per agent from the Purview audit log"/>
              <RadioButton x:Name="NavHits" Style="{StaticResource NavChild}" Tag="hits" Content="Policy hits" ToolTip="Purview DLP rule matches and DLP or Insider Risk alerts on agents"/>
              <RadioButton x:Name="NavCa" Style="{StaticResource NavChild}" Tag="ca" Content="Conditional Access" ToolTip="Whether a Conditional Access policy blocks each agent at High agent risk"/>
            </StackPanel>
          </StackPanel>
        </ScrollViewer>
      </Border>

      <Grid x:Name="PageHost" Grid.Column="1">

        <!-- Home: the state of the catalog, and the security pages' findings once they have been read -->
        <ScrollViewer x:Name="PageHome" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
          <StackPanel Margin="28,22,28,22">
            <TextBlock Text="Home" FontSize="26" FontWeight="SemiBold" Foreground="{StaticResource Ink}"/>
            <TextBlock Foreground="{StaticResource Muted}" Margin="0,4,0,20" TextWrapping="Wrap" Text="The state of the agents in your catalog. Select a card to open the page behind it. Security cards fill in once their page has been opened."/>
            <TextBlock Text="Agents" FontSize="16" FontWeight="SemiBold" Foreground="{StaticResource Ink}" Margin="0,0,0,10"/>
            <WrapPanel>
              <Button Style="{StaticResource HomeCard}" Tag="agents"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Total agents"/><TextBlock x:Name="HomeTotal" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeTotalSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="agents:blocked"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Blocked"/><TextBlock x:Name="HomeBlocked" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeBlockedSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="agents:owner"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Shared agents without an owner"/><TextBlock x:Name="HomeNoOwner" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeNoOwnerSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="ca"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="With an Entra agent identity"/><TextBlock x:Name="HomeIdentity" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeIdentitySub" Style="{StaticResource CardSub}"/></StackPanel></Button>
            </WrapPanel>
            <TextBlock Text="Security" FontSize="16" FontWeight="SemiBold" Foreground="{StaticResource Ink}" Margin="0,8,0,10"/>
            <WrapPanel>
              <Button Style="{StaticResource HomeCard}" Tag="alerts"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Defender alerts, 30 days"/><TextBlock x:Name="HomeAlerts" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeAlertsSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="agents:indicators"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Agents with risk indicators"/><TextBlock x:Name="HomeIndicators" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeIndicatorsSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="ca"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Not protected by Conditional Access"/><TextBlock x:Name="HomeCa" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeCaSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="tools:unused"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Unused MCP permissions"/><TextBlock x:Name="HomeMcp" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeMcpSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
              <Button Style="{StaticResource HomeCard}" Tag="users:unlicensed"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Users without a license"/><TextBlock x:Name="HomeUsers" Style="{StaticResource CardValue}" Text="-"/><TextBlock x:Name="HomeUsersSub" Style="{StaticResource CardSub}"/></StackPanel></Button>
            </WrapPanel>
          </StackPanel>
        </ScrollViewer>

        <!-- All agents: the registry -->
        <Grid x:Name="PageAgents">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid Grid.Row="0" Margin="24,16,24,0">
            <StackPanel VerticalAlignment="Center">
              <TextBlock Text="All agents" FontSize="26" FontWeight="SemiBold" Foreground="{StaticResource Ink}"/>
              <TextBlock Foreground="{StaticResource Muted}" Margin="0,4,0,0" Text="Find, inspect, contain and govern the agents in your catalog. Tick agents to act on them."/>
            </StackPanel>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Center">
              <Border Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Total agents"/><TextBlock x:Name="CountTotal" Style="{StaticResource CardValue}"/></StackPanel></Border>
              <Border Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Blocked"/><TextBlock x:Name="CountBlocked" Style="{StaticResource CardValue}" Foreground="#C42B1C"/></StackPanel></Border>
              <Border Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource CardLabel}" Text="Showing"/><TextBlock x:Name="CountShown" Style="{StaticResource CardValue}"/></StackPanel></Border>
            </StackPanel>
          </Grid>

          <!-- toolbar -->
          <Border Grid.Row="1" Padding="24,14,24,6">
            <Grid>
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
              <Grid Grid.Row="0">
                <Grid.ColumnDefinitions><ColumnDefinition Width="320"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                <TextBox x:Name="Search" Grid.Column="0" ToolTip="Search by name, publisher, platform or id"/>
                <TextBlock Grid.Column="0" Text="Search agents" Foreground="#9CA3AF" IsHitTestVisible="False" Margin="12,0,0,0" VerticalAlignment="Center">
                  <TextBlock.Style>
                    <Style TargetType="TextBlock">
                      <Setter Property="Visibility" Value="Collapsed"/>
                      <Style.Triggers><DataTrigger Binding="{Binding Text, ElementName=Search}" Value=""><Setter Property="Visibility" Value="Visible"/></DataTrigger></Style.Triggers>
                    </Style>
                  </TextBlock.Style>
                </TextBlock>
                <Border Grid.Column="1" Background="#E5E7EB" CornerRadius="7" Margin="14,0,0,0" Padding="1">
                  <StackPanel Orientation="Horizontal">
                    <RadioButton x:Name="FltAll" Content="All" GroupName="f" IsChecked="True" Style="{StaticResource Seg}"/>
                    <RadioButton x:Name="FltActive" Content="Active" GroupName="f" Style="{StaticResource Seg}"/>
                    <RadioButton x:Name="FltBlocked" Content="Blocked" GroupName="f" Style="{StaticResource Seg}"/>
                  </StackPanel>
                </Border>
                <Button x:Name="BtnReset" Grid.Column="2" Content="Reset filters" Style="{StaticResource Btn}" Padding="14,6" Margin="16,0,0,0" HorizontalAlignment="Left" IsEnabled="False"/>
                <StackPanel Grid.Column="3" Orientation="Horizontal" VerticalAlignment="Center">
                  <CheckBox x:Name="DetailColsBox" Content="Tools and sharing columns" Margin="0,0,18,0" ToolTip="Adds tools, MCP servers, sharing and channels to the grid (reads Defender agent records once)."/>
                  <CheckBox x:Name="RiskColsBox" Content="Risk indicator columns" Margin="0,0,18,0" ToolTip="Adds Defender's risk indicators and Entra ID Protection's risk detections (last 90 days) to the grid. Refresh catalog reads them again."/>
                  <CheckBox x:Name="AgentsOnlyBox" Content="Copilot agents only"/>
                </StackPanel>
              </Grid>
              <Border Grid.Row="1" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="8" Padding="14,10" Margin="0,12,0,0">
                <StackPanel>
                <WrapPanel VerticalAlignment="Center">
                  <TextBlock Text="FILTER BY" FontWeight="SemiBold" Foreground="{StaticResource Muted}" VerticalAlignment="Center" Margin="0,0,14,0"/>
                  <TextBlock Text="Stale" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <ComboBox x:Name="StaleBox" Width="205" SelectedIndex="0">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="No activity for 7+ days" Tag="activity:7"/>
                    <ComboBoxItem Content="No activity for 14+ days" Tag="activity:14"/>
                    <ComboBoxItem Content="No activity for 21+ days" Tag="activity:21"/>
                    <ComboBoxItem Content="No activity for 29+ days" Tag="activity:29"/>
                    <ComboBoxItem Content="Not modified for 30+ days" Tag="modified:30"/>
                    <ComboBoxItem Content="Not modified for 60+ days" Tag="modified:60"/>
                    <ComboBoxItem Content="Not modified for 90+ days" Tag="modified:90"/>
                    <ComboBoxItem Content="Not modified for 180+ days" Tag="modified:180"/>
                    <ComboBoxItem Content="Not modified for 365+ days" Tag="modified:365"/>
                  </ComboBox>
                  <CheckBox x:Name="NeverSeenBox" Content="include never seen" VerticalAlignment="Center" Margin="12,0,0,0" IsEnabled="False" ToolTip="Activity filters only: also match agents with no telemetry in the last 30 days"/>
                  <Rectangle Width="1" Fill="{StaticResource Line}" Margin="22,2,22,2"/>
                  <TextBlock Text="Risk" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <ComboBox x:Name="RiskBox" Width="175" SelectedIndex="0">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Informational or above" Tag="Informational"/>
                    <ComboBoxItem Content="Low or above" Tag="Low"/>
                    <ComboBoxItem Content="Medium or above" Tag="Medium"/>
                    <ComboBoxItem Content="High only" Tag="High"/>
                  </ComboBox>
                  <TextBlock Text="from" VerticalAlignment="Center" Margin="10,0,8,0"/>
                  <ComboBox x:Name="SignalBox" Width="155" SelectedIndex="0" ToolTip="Alerts come from Security for AI. Detections are BehaviorInfo records (real-time protection, Prompt Shield) that may never raise an alert.">
                    <ComboBoxItem Content="Alerts + detections" Tag="Both"/>
                    <ComboBoxItem Content="Alerts only" Tag="Alerts"/>
                    <ComboBoxItem Content="Detections only" Tag="Detections"/>
                  </ComboBox>
                  <Rectangle Width="1" Fill="{StaticResource Line}" Margin="22,2,22,2"/>
                  <TextBlock Text="Indicators" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <ComboBox x:Name="IndicatorBox" Width="215" SelectedIndex="0" ToolTip="Defender's risk indicators, and Entra ID Protection's risk detections of the last 90 days. Shows the Risk indicators and Entra risk columns.">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Any besides Published agent" Tag="notable"/>
                    <ComboBoxItem Content="Active threat" Tag="activeThreat"/>
                    <ComboBoxItem Content="At risk in Entra" Tag="entra"/>
                  </ComboBox>
                </WrapPanel>
                <WrapPanel VerticalAlignment="Center" Margin="0,10,0,0">
                  <TextBlock Text="" Width="84"/>
                  <TextBlock Text="Ownership" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <ComboBox x:Name="OwnerBox" Width="190" SelectedIndex="0" ToolTip="Shared agents whose owner is missing, deleted or disabled, with a suggested replacement">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Needs an owner" Tag="needs"/>
                    <ComboBoxItem Content="Missing an Entra sponsor" Tag="nosponsor"/>
                    <ComboBoxItem Content="Missing a sponsor or owner (Entra)" Tag="noboth"/>
                  </ComboBox>
                  <TextBlock Text="Blocked" VerticalAlignment="Center" Margin="14,0,8,0"/>
                  <ComboBox x:Name="BlockedBox" Width="165" SelectedIndex="0" ToolTip="How long an agent has stayed blocked, from this tool's logs and the 30-day audit trail">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Any time" Tag="0"/>
                    <ComboBoxItem Content="7+ days" Tag="7"/>
                    <ComboBoxItem Content="30+ days" Tag="30"/>
                    <ComboBoxItem Content="60+ days" Tag="60"/>
                    <ComboBoxItem Content="90+ days" Tag="90"/>
                  </ComboBox>
                  <Rectangle Width="1" Fill="{StaticResource Line}" Margin="22,2,22,2"/>
                  <TextBlock Text="Match" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <Border Background="#E5E7EB" CornerRadius="7" Padding="1" VerticalAlignment="Center">
                    <StackPanel Orientation="Horizontal">
                      <RadioButton x:Name="MatchAll" Content="All" GroupName="m" IsChecked="True" Style="{StaticResource Seg}" ToolTip="An agent must match every active Stale, Risk and Indicators filter (default)"/>
                      <RadioButton x:Name="MatchAny" Content="Any" GroupName="m" Style="{StaticResource Seg}" ToolTip="An agent may match any one of the active Stale, Risk and Indicators filters"/>
                    </StackPanel>
                  </Border>
                </WrapPanel>
                <WrapPanel VerticalAlignment="Center" Margin="0,10,0,0">
                  <TextBlock Text="" Width="84"/>
                  <TextBlock Text="Tools" VerticalAlignment="Center" Margin="0,0,8,0" Width="64" TextAlignment="Right"/>
                  <ComboBox x:Name="ToolsBox" Width="190" SelectedIndex="0" ToolTip="Reads Defender's declared tools and MCP servers for each agent">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Uses an MCP server" Tag="mcp"/>
                    <ComboBoxItem Content="Has declared tools" Tag="tools"/>
                    <ComboBoxItem Content="Has no declared tools" Tag="none"/>
                  </ComboBox>
                  <TextBlock Text="Permissions" VerticalAlignment="Center" Margin="22,0,8,0"/>
                  <ComboBox x:Name="PermBox" Width="250" SelectedIndex="0" ToolTip="Scans the Entra permissions of every agent that has an identity (a few minutes the first time)">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Holds any Entra permission" Tag="any"/>
                    <ComboBoxItem Content="Holds a Microsoft Graph application permission" Tag="graphapp"/>
                    <ComboBoxItem Content="Holds an MCP server permission" Tag="mcp"/>
                  </ComboBox>
                  <TextBlock Text="Access" VerticalAlignment="Center" Margin="22,0,8,0"/>
                  <ComboBox x:Name="AccessBox" Width="190" SelectedIndex="0" ToolTip="Who each agent is available to. Narrowing it is a softer step than blocking.">
                    <ComboBoxItem Content="None" Tag=""/>
                    <ComboBoxItem Content="Open to everyone" Tag="allowedForAll"/>
                    <ComboBoxItem Content="Restricted to some" Tag="allowedForSome"/>
                    <ComboBoxItem Content="Available to nobody" Tag="allowedForNone"/>
                  </ComboBox>
                </WrapPanel>
                </StackPanel>
              </Border>
            </Grid>
          </Border>

          <!-- grid -->
          <Border Grid.Row="2" Margin="24,8,24,0" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="8">
            <Grid>
              <DataGrid x:Name="Grid" AutoGenerateColumns="False" CanUserAddRows="False" CanUserDeleteRows="False" CanUserResizeRows="False"
                        HeadersVisibility="Column" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#F0F1F3" BorderThickness="0"
                        Background="White" SelectionMode="Single" RowHeaderWidth="0" IsReadOnly="False" SelectionUnit="FullRow">
                <DataGrid.Columns>
                  <DataGridTemplateColumn Width="46" SortMemberPath="Checked">
                    <DataGridTemplateColumn.Header><CheckBox x:Name="HeaderCheck" HorizontalAlignment="Center" ToolTip="Select or clear every visible row"/></DataGridTemplateColumn.Header>
                    <DataGridTemplateColumn.CellTemplate><DataTemplate>
                      <CheckBox IsChecked="{Binding Checked, UpdateSourceTrigger=PropertyChanged}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
                    </DataTemplate></DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Agent" Binding="{Binding Name}" Width="2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTemplateColumn Header="Status" Width="100" SortMemberPath="Status" IsReadOnly="True">
                    <DataGridTemplateColumn.CellTemplate><DataTemplate>
                      <Border>
                        <Border.Style>
                          <Style TargetType="Border" BasedOn="{StaticResource Pill}">
                            <Setter Property="Background" Value="#DFF6DD"/>
                            <Style.Triggers><DataTrigger Binding="{Binding IsBlocked}" Value="True"><Setter Property="Background" Value="#FDE7E9"/></DataTrigger></Style.Triggers>
                          </Style>
                        </Border.Style>
                        <TextBlock Text="{Binding Status}" FontWeight="SemiBold" FontSize="12">
                          <TextBlock.Style>
                            <Style TargetType="TextBlock">
                              <Setter Property="Foreground" Value="#0B6A0B"/>
                              <Style.Triggers><DataTrigger Binding="{Binding IsBlocked}" Value="True"><Setter Property="Foreground" Value="#A4262C"/></DataTrigger></Style.Triggers>
                            </Style>
                          </TextBlock.Style>
                        </TextBlock>
                      </Border>
                    </DataTemplate></DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="1.5*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Platform" Binding="{Binding Platform}" Width="1.2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Publisher" Binding="{Binding Publisher}" Width="1.2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Owner" Binding="{Binding Owner}" Width="1.4*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Tools" Binding="{Binding ToolCount}" Width="62" SortMemberPath="ToolCountSort" IsReadOnly="True" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="MCP servers" Binding="{Binding Mcp}" Width="1.3*" IsReadOnly="True" ElementStyle="{StaticResource Cell}" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Shared with" Binding="{Binding SharedCount}" Width="105" IsReadOnly="True" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Channels" Binding="{Binding Channels}" Width="1.2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Permissions held" Binding="{Binding PermNote}" Width="2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Modified" Binding="{Binding Modified}" Width="95" IsReadOnly="True"/>
                  <DataGridTextColumn Header="Blocked for" Binding="{Binding BlockedFor}" Width="95" SortMemberPath="BlockedForSort" IsReadOnly="True"/>
                  <DataGridTextColumn Header="Last activity" Binding="{Binding LastActivity}" Width="105" SortMemberPath="LastActivity" IsReadOnly="True"/>
                  <DataGridTextColumn Header="Idle days" Binding="{Binding Idle}" Width="80" SortMemberPath="IdleSort" IsReadOnly="True"/>
                  <DataGridTemplateColumn Header="Risk" Width="110" SortMemberPath="RiskSort" IsReadOnly="True">
                    <DataGridTemplateColumn.CellTemplate><DataTemplate>
                      <TextBlock Text="{Binding Risk}" FontWeight="SemiBold">
                        <TextBlock.Style>
                          <Style TargetType="TextBlock">
                            <Setter Property="Foreground" Value="#1F2937"/>
                            <Style.Triggers>
                              <DataTrigger Binding="{Binding Risk}" Value="High"><Setter Property="Foreground" Value="#A4262C"/></DataTrigger>
                              <DataTrigger Binding="{Binding Risk}" Value="Medium"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                            </Style.Triggers>
                          </Style>
                        </TextBlock.Style>
                      </TextBlock>
                    </DataTemplate></DataGridTemplateColumn.CellTemplate>
                  </DataGridTemplateColumn>
                  <DataGridTextColumn Header="Alerts" Binding="{Binding Alerts}" Width="62" SortMemberPath="AlertsSort" IsReadOnly="True"/>
                  <DataGridTextColumn Header="Detections" Binding="{Binding Detections}" Width="90" SortMemberPath="DetectionsSort" IsReadOnly="True"/>
                  <DataGridTextColumn Header="Why" Binding="{Binding Why}" Width="2*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Risk indicators" Binding="{Binding Indicators}" Width="2*" SortMemberPath="IndicatorsSort" IsReadOnly="True" ElementStyle="{StaticResource Cell}" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Entra risk" Binding="{Binding EntraRisk}" Width="2*" SortMemberPath="EntraRiskSort" IsReadOnly="True" ElementStyle="{StaticResource Cell}" Visibility="Collapsed"/>
                  <DataGridTextColumn Header="Available to" Binding="{Binding Availability}" Width="150" IsReadOnly="True" Visibility="Collapsed" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Suggested owner" Binding="{Binding Suggested}" Width="1.5*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                  <DataGridTextColumn Header="Ownership note" Binding="{Binding OwnerNote}" Width="1.5*" IsReadOnly="True" ElementStyle="{StaticResource Cell}"/>
                </DataGrid.Columns>
              </DataGrid>
              <StackPanel x:Name="EmptyNote" HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed">
                <TextBlock x:Name="EmptyText" Foreground="{StaticResource Muted}" FontSize="14" HorizontalAlignment="Center"/>
              </StackPanel>
            </Grid>
          </Border>

          <!-- action bar: inspect and export on the first row, changes on the second -->
          <Border Grid.Row="3" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="24,12" Margin="0,12,0,0">
            <Grid>
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0" Orientation="Horizontal" VerticalAlignment="Center">
                <TextBlock x:Name="SelectedText" FontWeight="SemiBold" VerticalAlignment="Center" MinWidth="110"/>
                <Button x:Name="BtnSelectVisible" Content="Select visible" Style="{StaticResource BtnLink}" Margin="12,0,0,0"/>
                <Button x:Name="BtnClearSel" Content="Clear selection" Style="{StaticResource BtnLink}" Margin="6,0,0,0"/>
              </StackPanel>
              <StackPanel Grid.Row="0" Orientation="Horizontal" HorizontalAlignment="Right">
                <Button x:Name="BtnDetails" Content="Details..." Style="{StaticResource Btn}" Padding="12,8" Margin="0,0,8,0" IsEnabled="False" ToolTip="Full record of the highlighted agent: sharing, tools, MCP servers, permissions, identity and usage. Double-click a row does the same."/>
                <Button x:Name="BtnAi" Content="AI activity..." Style="{StaticResource Btn}" Padding="12,8" Margin="0,0,8,0" IsEnabled="False" ToolTip="Risky AI activity of the highlighted agent from the Purview audit log: jailbreak attempts, prompt injection, blocked tool calls."/>
                <Button x:Name="BtnExport" Content="Export" Style="{StaticResource Btn}" Padding="12,8" Margin="0,0,8,0"/>
                <Button x:Name="BtnUndo" Content="Undo last run" Style="{StaticResource Btn}" Padding="12,8" IsEnabled="False"/>
              </StackPanel>
              <StackPanel Grid.Row="1" Orientation="Horizontal" VerticalAlignment="Center" Margin="0,10,0,0">
                <Button x:Name="BtnApplyOwner" Content="Apply suggested" Style="{StaticResource Btn}" Margin="0,0,8,0" IsEnabled="False" ToolTip="Adds the suggested owner (or sponsor) to the ticked agents. Choose an Ownership filter first: Needs an owner, Missing an Entra sponsor, or Missing a sponsor or owner. Only rows that show a suggestion can be applied."/>
                <Button x:Name="BtnRestrict" Content="Restrict access..." Style="{StaticResource Btn}" Margin="0,0,8,0" IsEnabled="False" ToolTip="Narrow who can use the selected agents (nobody, their owner, named users and groups) or reopen them. A softer step than Block; the old scope is saved for Undo."/>
                <Button x:Name="BtnAssign" Content="Assign owner..." Style="{StaticResource Btn}" Margin="0,0,8,0" IsEnabled="False" ToolTip="Pick a new owner for the selected agents. Only shared agents can be reassigned; the button stays off until one is selected."/>
                <Button x:Name="BtnCompromise" Content="Entra risk &#9662;" Style="{StaticResource Btn}" IsEnabled="False" ToolTip="Entra actions for the selected agents' identities: confirm them as compromised (risk level High, which a Conditional Access policy that blocks high agent risk then enforces) or clear that flag (Security Administrator role), check Conditional Access, or revoke the sessions of their agent user accounts.">
                  <Button.ContextMenu>
                    <ContextMenu>
                      <MenuItem Header="Confirm as compromised..." ToolTip="Entra sets the risk level to High. Undo last run dismisses it."/>
                      <MenuItem Header="Clear the compromised flag..." ToolTip="Dismiss the Entra risk of the selected agents. Entra shows them as dismissed afterwards."/>
                      <MenuItem Header="Check Conditional Access..." ToolTip="Read-only. Check whether a Conditional Access policy blocks each ticked agent at High agent risk, and which policies apply. With nothing ticked it checks every agent that has an Entra identity."/>
                      <MenuItem Header="Revoke sessions..." ToolTip="End the sessions of the ticked agents' user accounts, so a block or a Conditional Access change applies at once instead of when their tokens expire. An agent identity's own tokens cannot be revoked. Cannot be undone, and needs nothing undone."/>
                    </ContextMenu>
                  </Button.ContextMenu>
                </Button>
              </StackPanel>
              <StackPanel Grid.Row="1" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
                <CheckBox x:Name="IdentityBox" Content="Verify identity state" VerticalAlignment="Center" Margin="0,0,14,0" ToolTip="Checks that the agent's Entra identity ends up disabled after a block (enabled after an unblock). The platform normally does this itself within seconds; the tool only forces it if that did not happen."/>
                <Button x:Name="BtnUnblock" Content="Unblock selected" Style="{StaticResource BtnGood}" Margin="0,0,10,0" MinWidth="150" IsEnabled="False"/>
                <Button x:Name="BtnBlock" Content="Block selected" Style="{StaticResource BtnDanger}" MinWidth="150" IsEnabled="False"/>
              </StackPanel>
            </Grid>
          </Border>

        </Grid>
      </Grid>
    </Grid>

    <!-- status -->
    <Border Grid.Row="2" Background="#F9FAFB" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="24,7">
      <TextBlock x:Name="Status" Foreground="{StaticResource Muted}" FontSize="12" TextTrimming="CharacterEllipsis"/>
    </Border>
  </Grid>
</Window>
'@

# Row model with change notification so checkboxes, status pills and analysis columns update live.
if (-not ('AgentRow' -as [type])) {
    $notifyProps = 'Checked:bool', 'IsBlocked:bool', 'LastActivity:string', 'Idle:string', 'IdleSort:int',
                   'Risk:string', 'RiskSort:int', 'Alerts:string', 'AlertsSort:int', 'Detections:string', 'DetectionsSort:int', 'Why:string', 'PermNote:string', 'Kind:string', 'ToolCount:string', 'ToolCountSort:int', 'Mcp:string', 'ToolsText:string', 'SharedCount:string', 'Channels:string', 'Owner:string', 'Suggested:string', 'OwnerNote:string', 'BlockedFor:string', 'BlockedForSort:int', 'Availability:string',
                   'Indicators:string', 'IndicatorsSort:int', 'EntraRisk:string', 'EntraRiskSort:int'
    $props = foreach ($np in $notifyProps) {
        $n, $t = $np -split ':'
        "private $t _$n; public $t $n { get { return _$n; } set { if (_$n == value) return; _$n = value; Notify(`"$n`"); $(if ($n -eq 'IsBlocked') { 'Notify("Status");' }) } }"
    }
    Add-Type -ReferencedAssemblies System.ObjectModel -TypeDefinition @"
using System.ComponentModel;
public class AgentRow : INotifyPropertyChanged {
    public event PropertyChangedEventHandler PropertyChanged;
    private void Notify(string p) { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs(p)); }
    public string Status { get { return IsBlocked ? "Blocked" : "Active"; } }
    public string Id { get; set; }
    public string Name { get; set; }
    public string Platform { get; set; }
    public string Publisher { get; set; }
    public string Hosts { get; set; }
    public string Modified { get; set; }
    public object Package { get; set; }
    $($props -join "`n    ")
}
"@
}

$ConfirmXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Confirm the action" Width="500" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="White" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Grid Margin="28,24,28,22">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Orientation="Horizontal">
      <Border x:Name="Badge" Width="40" Height="40" CornerRadius="20" Background="#FDE7E9">
        <TextBlock x:Name="BadgeText" Text="!" FontSize="22" FontWeight="Bold" Foreground="#C42B1C" HorizontalAlignment="Center" VerticalAlignment="Center"/>
      </Border>
      <StackPanel Margin="14,0,0,0" VerticalAlignment="Center">
        <TextBlock Text="Confirm the action" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
        <TextBlock x:Name="Message" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </StackPanel>
    <Border Grid.Row="1" Margin="0,18,0,0" BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="8" Background="#F9FAFB">
      <ListBox x:Name="Names" MaxHeight="190" BorderThickness="0" Background="Transparent" Padding="6,4"/>
    </Border>
    <TextBlock Grid.Row="2" Text="You can reverse this with the opposite action or Undo last run." Foreground="#6B7280" FontSize="12" Margin="0,12,0,0"/>
    <StackPanel Grid.Row="3" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
      <Button x:Name="BtnCancel" Content="Cancel" Style="{DynamicResource Btn}" IsCancel="True" IsDefault="True" MinWidth="100" Margin="0,0,10,0"/>
      <Button x:Name="BtnOk" Style="{DynamicResource BtnDanger}" MinWidth="160"/>
    </StackPanel>
  </Grid>
</Window>
'@

function New-ConfirmDialog {
    param([object[]]$Rows, [string]$Verb, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($ConfirmXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $count = @($Rows).Count
    $noun = if ($count -eq 1) { 'agent' } else { 'agents' }
    $d.FindName('Message').Text = "You are about to $($Verb.ToLowerInvariant()) $count $noun."
    $names = $d.FindName('Names')
    $usage = @{}
    if ($count -le 25) {
        try { $pk = @($Rows | ForEach-Object { $_.Package }); Add-PackageUsage $pk; foreach ($q in $pk) { $usage[$q.id] = $q } } catch { Write-Verbose $_.Exception.Message }
    }
    foreach ($r in @($Rows) | Select-Object -First 50) {
        $x = $usage[$r.Id]
        $label = if ($x -and $null -ne $x.ActiveUsers) { "{0}    ({1} active users, last used {2})" -f $r.Name, $x.ActiveUsers, $x.LastUsed } else { $r.Name }
        [void]$names.Items.Add($label)
    }
    if ($count -gt 50) { [void]$names.Items.Add("... and $($count - 50) more") }
    $ok = $d.FindName('BtnOk'); $ok.Content = "$Verb $count $noun"
    if ($Verb -eq 'Unblock') {
        $ok.SetResourceReference([Windows.Controls.Control]::StyleProperty, 'BtnGood')
        $d.FindName('Badge').Background = '#DFF6DD'; $d.FindName('BadgeText').Foreground = '#0B6A0B'; $d.FindName('BadgeText').Text = 'i'
    }
    $script:confirmDialog = $d
    $ok.Add_Click({ $script:confirmDialog.DialogResult = $true })
    $d
}

$RestrictXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Restrict access" Width="580" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="White" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <StackPanel Margin="28,24,28,22">
    <TextBlock Text="Restrict who can use the selected agents" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
    <TextBlock x:Name="Info" Foreground="#4B5563" Margin="0,4,0,10" TextWrapping="Wrap"/>
    <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="8" Background="#F9FAFB" Margin="0,0,0,16">
      <ListBox x:Name="Names" MaxHeight="96" BorderThickness="0" Background="Transparent" Padding="6,4" ScrollViewer.HorizontalScrollBarVisibility="Disabled" ToolTip="The selected agents and who they are available to and deployed to now. This list is only for review.">
        <ListBox.ItemContainerStyle><Style TargetType="ListBoxItem"><Setter Property="Focusable" Value="False"/><Setter Property="IsHitTestVisible" Value="False"/></Style></ListBox.ItemContainerStyle>
        <ListBox.ItemTemplate><DataTemplate><TextBlock Text="{Binding}" TextWrapping="Wrap"/></DataTemplate></ListBox.ItemTemplate>
      </ListBox>
    </Border>
    <RadioButton GroupName="scope" IsChecked="True" Margin="0,0,0,8" Content="Nobody: the agent stays in the catalog, no one can use it"/>
    <RadioButton x:Name="OptOwner" GroupName="scope" Margin="0,0,0,8" Content="Its owner only"/>
    <RadioButton x:Name="OptUsers" GroupName="scope" Margin="0,0,0,6" Content="These users and groups, picked from Entra"/>
    <StackPanel Margin="22,0,0,8" IsEnabled="{Binding IsChecked, ElementName=OptUsers}">
      <DockPanel>
        <Border DockPanel.Dock="Right" Background="#E5E7EB" CornerRadius="7" Padding="1" Margin="8,0,0,0" VerticalAlignment="Center">
          <StackPanel Orientation="Horizontal">
            <RadioButton x:Name="KindUsers" Content="Users" GroupName="kind" IsChecked="True" Style="{DynamicResource Seg}" ToolTip="Search people"/>
            <RadioButton x:Name="KindGroups" Content="Groups" GroupName="kind" Style="{DynamicResource Seg}" ToolTip="Search groups (asks for group read access the first time)"/>
          </StackPanel>
        </Border>
        <Grid>
          <TextBox x:Name="PickSearch" Padding="8,6" BorderBrush="#D1D5DB"/>
          <TextBlock x:Name="PickHint" Text="Search the directory by name or email" Foreground="#9CA3AF" IsHitTestVisible="False" Margin="10,0,0,0" VerticalAlignment="Center"/>
        </Grid>
      </DockPanel>
      <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="6" Margin="0,6,0,0" Background="#F9FAFB">
        <ListBox x:Name="PickResults" Height="104" BorderThickness="0" Background="Transparent" Padding="2" ToolTip="Double-click to add"/>
      </Border>
      <TextBlock Text="Selected (double-click to remove)" Foreground="#4B5563" FontSize="12" Margin="0,8,0,3"/>
      <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="6" Background="White">
        <ListBox x:Name="PickChosen" Height="64" BorderThickness="0" Background="Transparent" Padding="2"/>
      </Border>
    </StackPanel>
    <RadioButton x:Name="OptAll" GroupName="scope" Margin="0,0,0,12" Content="Everyone (reopen the agent)"/>
    <CheckBox x:Name="Deploy" Margin="0,0,0,4" Content="Also apply this choice to deployment" ToolTip="Deployment is the set of people the agent is installed for; availability is the set who may use it."/>
    <TextBlock Margin="22,0,0,0" Foreground="#6B7280" FontSize="12" TextWrapping="Wrap" Text="Deployment follows the choice above: nobody, the same users and groups, or everyone. Leave it unticked to change only who can use the agent."/>
    <TextBlock x:Name="Note" Foreground="#6B7280" FontSize="12" Margin="0,10,0,0" TextWrapping="Wrap" Text="Reverse this with Undo last run, or by choosing Everyone."/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,18,0,0">
      <Button x:Name="BtnCancel" Content="Cancel" Style="{DynamicResource Btn}" IsCancel="True" MinWidth="100" Margin="0,0,10,0"/>
      <Button x:Name="BtnOk" Content="Apply" Style="{DynamicResource BtnAccent}" MinWidth="120"/>
    </StackPanel>
  </StackPanel>
</Window>
'@

# Groups by name prefix (enabled or not: a group has no sign-in state).
function Find-DirectoryGroups {
    param([string]$Text, [int]$Top = 40)
    $uri = "https://graph.microsoft.com/v1.0/groups?`$top=$Top&`$select=id,displayName,mail,groupTypes,securityEnabled"
    $q = $Text.Trim()
    if ($q) {
        $e = $q.Replace("'", "''")
        $uri += "&`$filter=" + [uri]::EscapeDataString("startswith(displayName,'$e') or startswith(mail,'$e')")
    }
    $r = Invoke-Graph -Uri $uri
    @($r.value | Sort-Object displayName | ForEach-Object {
        [pscustomobject]@{ Id = $_.id; Name = $_.displayName; Mail = $_.mail; Kind = $(if (@($_.groupTypes) -contains 'Unified') { 'Microsoft 365' } elseif ($_.securityEnabled) { 'Security' } else { 'Distribution' }) }
    })
}

# Build the restrict dialog (not shown yet). The users and groups come from a searchable list over the directory.
function New-RestrictDialog {
    param([object[]]$Rows, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($RestrictXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $count = @($Rows).Count
    $d.FindName('Info').Text = "$count agent$(if ($count -ne 1) { 's' }) selected. The scope they have now is saved first, so Undo last run puts it back."
    $names = $d.FindName('Names')
    foreach ($r in @($Rows) | Select-Object -First 40) {
        $deployed = Get-AccessLabel $r.Package.deployedTo
        [void]$names.Items.Add(('{0}    (available to: {1}; deployed to: {2})' -f $r.Name, (Get-AccessLabel $r.Package.availableTo), $(if ($deployed) { $deployed } else { 'unknown' })))
    }
    if ($count -gt 40) { [void]$names.Items.Add("... and $($count - 40) more") }

    $script:restrictPicker = @{ Window = $d; Search = $d.FindName('PickSearch'); Hint = $d.FindName('PickHint'); Results = $d.FindName('PickResults'); Chosen = $d.FindName('PickChosen'); Note = $d.FindName('Note') }
    $script:restrictResult = $null
    $p = $script:restrictPicker
    $p.Kind = { if ($script:restrictPicker.Window.FindName('KindGroups').IsChecked) { 'group' } else { 'user' } }
    $p.AddItem = {
        param($entity)
        $c = $script:restrictPicker.Chosen
        if (@($c.Items | Where-Object { $_.Tag.resourceId -eq $entity.resourceId }).Count) { return }
        $item = New-Object Windows.Controls.ListBoxItem
        $item.Content = ('{0}: {1}' -f (Get-Culture).TextInfo.ToTitleCase($entity.resourceType), $entity.Label); $item.Tag = $entity; $item.Padding = '6,3'
        [void]$c.Items.Add($item)
    }
    $p.Run = {
        $q = $script:restrictPicker
        $kind = & $q.Kind
        $q.Note.Text = 'Searching...'
        try {
            if ($kind -eq 'group' -and -not (Test-GraphScope 'Group.Read.All')) {
                $q.Note.Text = 'Granting group read access: finish the sign-in window...'
                $q.Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background)
                Request-GraphScope 'Group.Read.All'
            }
            $found = @(if ($kind -eq 'group') { Find-DirectoryGroups -Text $q.Search.Text } else { Find-DirectoryUsers -Text $q.Search.Text })
            $q.Results.Items.Clear()
            foreach ($f in $found) {
                $item = New-Object Windows.Controls.ListBoxItem
                if ($kind -eq 'group') { $item.Content = ('{0}    ({1})' -f $f.Name, $f.Kind); $item.Tag = [pscustomobject]@{ resourceType = 'group'; resourceId = $f.Id; Label = $f.Name } }
                else { $item.Content = ('{0}    ({1})' -f $f.Name, $f.Upn); $item.Tag = [pscustomobject]@{ resourceType = 'user'; resourceId = $f.Id; Label = $f.Upn } }
                $item.Padding = '6,3'
                [void]$q.Results.Items.Add($item)
            }
            $q.Note.Text = if ($found.Count -eq 0) { "No matching $($kind)s." } elseif ($found.Count -ge 40) { 'Showing the first 40. Type more to narrow the list. Double-click to add.' } else { "$($found.Count) $kind(s). Double-click to add." }
        } catch {
            $q.Note.Text = 'Could not read the directory: ' + $_.Exception.Message
            if ($kind -eq 'group') { $q.Window.FindName('KindUsers').IsChecked = $true }
        }
    }
    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(350)
    $p.Timer = $timer
    $timer.Add_Tick({ $script:restrictPicker.Timer.Stop(); & $script:restrictPicker.Run })
    $p.Search.Add_TextChanged({
        $script:restrictPicker.Hint.Visibility = if ($script:restrictPicker.Search.Text) { 'Collapsed' } else { 'Visible' }
        $script:restrictPicker.Timer.Stop(); $script:restrictPicker.Timer.Start()
    })
    $d.FindName('KindUsers').Add_Checked({ $script:restrictPicker.Results.Items.Clear(); & $script:restrictPicker.Run })
    $d.FindName('KindGroups').Add_Checked({ $script:restrictPicker.Results.Items.Clear(); & $script:restrictPicker.Run })
    $d.FindName('OptUsers').Add_Checked({ if ($script:restrictPicker.Results.Items.Count -eq 0) { & $script:restrictPicker.Run } })
    $p.Results.Add_MouseDoubleClick({ $sel = $script:restrictPicker.Results.SelectedItem; if ($sel) { & $script:restrictPicker.AddItem $sel.Tag } })
    $p.Chosen.Add_MouseDoubleClick({ $sel = $script:restrictPicker.Chosen.SelectedItem; if ($sel) { $script:restrictPicker.Chosen.Items.Remove($sel) } })

    $d.FindName('BtnOk').Add_Click({
        $dlg = $script:restrictPicker.Window; $note = $script:restrictPicker.Note
        try {
            $to = 'None'; $ownerOnly = $false; $entities = @()
            if ($dlg.FindName('OptOwner').IsChecked) { $to = 'Some'; $ownerOnly = $true }
            elseif ($dlg.FindName('OptUsers').IsChecked) {
                $to = 'Some'
                $entities = @($script:restrictPicker.Chosen.Items | ForEach-Object { $_.Tag })
                if (-not $entities.Count) { throw 'Pick at least one user or group: search, then double-click a result.' }
            }
            elseif ($dlg.FindName('OptAll').IsChecked) { $to = 'All' }
            $script:restrictResult = @{ To = $to; OwnerOnly = $ownerOnly; Entities = $entities; Deploy = [bool]$dlg.FindName('Deploy').IsChecked }
            $dlg.DialogResult = $true
        } catch { $note.Text = $_.Exception.Message; $note.Foreground = '#B91C1C' }
    })
    $d
}

# Ask how to restrict the selected rows. Returns @{ To; OwnerOnly; Entities; Deploy }, or $null when cancelled.
function Read-RestrictChoice {
    param([object[]]$Rows, [System.Windows.Window]$Owner)
    $d = New-RestrictDialog -Rows $Rows -Owner $Owner
    if ($d.ShowDialog()) { $script:restrictResult } else { $null }
}

$OwnerPromptXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Assign owner" Width="540" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="White" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <StackPanel Margin="28,24,28,22">
    <TextBlock Text="Assign owner" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
    <TextBlock x:Name="Info" Foreground="#4B5563" Margin="0,4,0,14" TextWrapping="Wrap"/>
    <Grid>
      <TextBox x:Name="Search" Padding="10,8" BorderBrush="#D1D5DB" FontSize="14"/>
      <TextBlock Text="Search by name or email" Foreground="#9CA3AF" IsHitTestVisible="False" Margin="12,0,0,0" VerticalAlignment="Center" FontSize="14">
        <TextBlock.Style>
          <Style TargetType="TextBlock">
            <Setter Property="Visibility" Value="Collapsed"/>
            <Style.Triggers><DataTrigger Binding="{Binding Text, ElementName=Search}" Value=""><Setter Property="Visibility" Value="Visible"/></DataTrigger></Style.Triggers>
          </Style>
        </TextBlock.Style>
      </TextBlock>
    </Grid>
    <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="8" Margin="0,10,0,0" Background="#F9FAFB">
      <ListBox x:Name="Users" Height="230" BorderThickness="0" Background="Transparent" Padding="4" HorizontalContentAlignment="Stretch"/>
    </Border>
    <TextBlock x:Name="Note" Foreground="#6B7280" FontSize="12" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,16,0,0">
      <Button x:Name="BtnCancel" Content="Cancel" Style="{DynamicResource Btn}" IsCancel="True" MinWidth="100" Margin="0,0,10,0"/>
      <Button x:Name="BtnOk" Content="Assign" Style="{DynamicResource BtnAccent}" IsDefault="True" MinWidth="120" IsEnabled="False"/>
    </StackPanel>
  </StackPanel>
</Window>
'@

# Enabled users from Entra whose name, sign-in name or email starts with the text (all users, first page, when empty).
function Find-DirectoryUsers {
    param([string]$Text, [int]$Top = 40)
    $uri = "https://graph.microsoft.com/v1.0/users?`$top=$([Math]::Max($Top, 100))&`$select=id,displayName,userPrincipalName,mail,accountEnabled"
    $q = $Text.Trim()
    if ($q) {
        $e = $q.Replace("'", "''")
        $uri += "&`$filter=" + [uri]::EscapeDataString("startswith(displayName,'$e') or startswith(userPrincipalName,'$e') or startswith(mail,'$e')")
    }
    $r = Invoke-Graph -Uri $uri
    # Agent users (the accounts agents get) come back from the same endpoint; they are not people.
    @($r.value | Where-Object { $_.accountEnabled -and "$($_.'@odata.type')" -notmatch 'agentUser' } | Sort-Object displayName | Select-Object -First $Top |
        ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName; Upn = $_.userPrincipalName; Enabled = $true } })
}

# Build the owner picker window: type to search Entra, pick a person, Assign.
function New-OwnerPicker {
    param([int]$Count, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($OwnerPromptXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $d.FindName('Info').Text = "The selected $Count agent(s) will be assigned to the person you pick."
    $script:picker = @{ Window = $d; Search = $d.FindName('Search'); List = $d.FindName('Users'); Ok = $d.FindName('BtnOk'); Note = $d.FindName('Note'); Chosen = $null }
    $script:picker.Run = {
        $script:picker.Note.Text = 'Searching...'
        try {
            $found = @(Find-DirectoryUsers -Text $script:picker.Search.Text)
            $script:picker.List.Items.Clear()
            foreach ($u in $found) {
                $item = New-Object Windows.Controls.ListBoxItem
                $item.Content = ('{0}    ({1})' -f $u.Name, $u.Upn); $item.Tag = $u; $item.Padding = '8,6'
                [void]$script:picker.List.Items.Add($item)
            }
            $script:picker.Note.Text = if ($found.Count -eq 0) { 'No matching enabled users.' }
                                       elseif ($found.Count -ge 40) { 'Showing the first 40. Type more to narrow the list.' }
                                       else { "$($found.Count) user(s). Select one." }
        } catch { $script:picker.Note.Text = 'Could not read the directory: ' + $_.Exception.Message }
    }
    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(350)
    $script:picker.Timer = $timer
    $timer.Add_Tick({ $script:picker.Timer.Stop(); & $script:picker.Run })
    $script:picker.Search.Add_TextChanged({ $script:picker.Timer.Stop(); $script:picker.Timer.Start() })
    $script:picker.List.Add_SelectionChanged({
        $sel = $script:picker.List.SelectedItem
        $script:picker.Chosen = if ($sel) { $sel.Tag } else { $null }
        $script:picker.Ok.IsEnabled = [bool]$script:picker.Chosen
    })
    $script:picker.List.Add_MouseDoubleClick({ if ($script:picker.Chosen) { $script:picker.Window.DialogResult = $true } })
    $script:picker.Ok.Add_Click({ $script:picker.Window.DialogResult = $true })
    $d.Add_ContentRendered({ $script:picker.Search.Focus(); if ($script:picker.List.Items.Count -eq 0) { & $script:picker.Run } })
    $d
}

# Ask who should own the selected agents. Returns the chosen user ({ Id, Name, Upn }) or $null when cancelled.
function Read-OwnerPrompt {
    param([int]$Count, [System.Windows.Window]$Owner)
    $d = New-OwnerPicker -Count $Count -Owner $Owner
    if ($d.ShowDialog() -and $script:picker.Chosen) { return $script:picker.Chosen }
    $null
}

# Owner as shown in the grid: the UPN, a marker when the account is gone, blank when there is no owner.
function Get-OwnerLabel {
    param([object]$Package)
    if (-not $Package.ownerId -or $Package.ownerId -eq '00000000-0000-0000-0000-000000000000') { return '' }
    $u = Get-UserInfo $Package.ownerId
    if ($u.Exists) { if ($u.Enabled) { $u.Upn } else { "$($u.Upn) (disabled)" } } else { '(account no longer exists)' }
}

$DetailXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Agent details" Width="1040" Height="700" MinWidth="760" MinHeight="480" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style TargetType="TabItem">
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="bd" Padding="12,9" Margin="0,0,2,0" Background="Transparent" BorderBrush="Transparent" BorderThickness="0,0,0,2" Cursor="Hand" TextElement.Foreground="#4B5563" TextElement.FontWeight="SemiBold">
              <ContentPresenter ContentSource="Header" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#EEF2F7"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="#0F6CBD"/>
                <Setter TargetName="bd" Property="TextElement.Foreground" Value="#0F6CBD"/>
                <Setter TargetName="bd" Property="Background" Value="White"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,16">
      <StackPanel>
        <TextBlock x:Name="Title" FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Loading..."/>
        <TextBlock x:Name="Subtitle" Foreground="#6B7280" Margin="0,2,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </Border>
    <TabControl x:Name="Tabs" Grid.Row="1" Margin="16,12,16,0" Background="White" BorderBrush="#E5E7EB">
      <TabItem Header="Overview">
        <DataGrid x:Name="OvGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Field" Binding="{Binding Field}" Width="220" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Sharing">
        <DataGrid x:Name="ShGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Field" Binding="{Binding Field}" Width="280" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem x:Name="TabTools" Header="Tools and MCP">
        <DataGrid x:Name="ToolGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="100" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="110" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Authentication" Binding="{Binding Authentication}" Width="120" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Approval" Binding="{Binding Approval}" Width="90" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Description" Binding="{Binding Description}" Width="2*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem x:Name="TabData" Header="Data">
        <DataGrid x:Name="DataGrid2" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="160" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem x:Name="TabPerms" Header="Permissions">
        <DataGrid x:Name="PermGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Held by" Binding="{Binding Source}" Width="170" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="100" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Resource" Binding="{Binding Resource}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Permission" Binding="{Binding Permission}" Width="1.6*" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Consent" Binding="{Binding Consent}" Width="110" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Identity">
        <DataGrid x:Name="IdGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Field" Binding="{Binding Field}" Width="260" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Usage">
        <DataGrid x:Name="UsGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Field" Binding="{Binding Field}" Width="260" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem x:Name="TabRisk" Header="Risk">
        <DataGrid x:Name="RiskGrid" Style="{StaticResource Grid}">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Field" Binding="{Binding Field}" Width="260" ElementStyle="{StaticResource Wrap}"/>
            <DataGridTextColumn Header="Value" Binding="{Binding Value}" Width="*" ElementStyle="{StaticResource Wrap}"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem x:Name="TabAi" Header="AI activity">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="210"/></Grid.RowDefinitions>
          <Border Padding="12,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
            <DockPanel>
              <Button x:Name="BtnAiLoad" Content="Load from Purview audit" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Searches the Microsoft Purview audit log. The first search can take minutes; every agent you open afterwards reuses it."/>
              <ComboBox x:Name="AiDaysBox" DockPanel.Dock="Right" SelectedIndex="0" Width="110" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="How far back to search. The service takes about a minute for 7 days and about ten minutes for 30.">
                <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
              </ComboBox>
              <Button x:Name="BtnAiConv" Content="Whole conversation" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" IsEnabled="False" ToolTip="Show every event of the highlighted event's conversation in order, or go back to all events."/>
              <CheckBox x:Name="AiRiskyOnly" Content="Risky only" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="12,0,0,0"/>
              <TextBlock x:Name="AiNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563" Text="Not loaded yet."/>
            </DockPanel>
          </Border>
          <DataGrid x:Name="AiGrid" Grid.Row="1" Style="{StaticResource Grid}">
            <DataGrid.Columns>
              <DataGridTextColumn Header="Time" Binding="{Binding Time, StringFormat=yyyy-MM-dd HH:mm}" Width="130" ElementStyle="{StaticResource Wrap}"/>
              <DataGridTextColumn Header="User" Binding="{Binding User}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
              <DataGridTextColumn Header="App" Binding="{Binding App}" Width="120" ElementStyle="{StaticResource Wrap}"/>
              <DataGridTextColumn Header="Event" Binding="{Binding Kind}" Width="110" ElementStyle="{StaticResource Wrap}"/>
              <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="70">
                <DataGridTextColumn.ElementStyle>
                  <Style TargetType="TextBlock">
                    <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Center"/>
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Risk}" Value="High"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                      <DataTrigger Binding="{Binding Risk}" Value="Medium"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                    </Style.Triggers>
                  </Style>
                </DataGridTextColumn.ElementStyle>
              </DataGridTextColumn>
              <DataGridTextColumn Header="What happened" Binding="{Binding Summary}" Width="2*" ElementStyle="{StaticResource Wrap}"/>
              <DataGridTextColumn Header="Signals" Binding="{Binding Signals}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
            </DataGrid.Columns>
          </DataGrid>
          <Border Grid.Row="2" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
            <DataGrid x:Name="AiDetailGrid" Style="{StaticResource Grid}">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="130" ElementStyle="{StaticResource Wrap}"/>
                <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
                <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3*" ElementStyle="{StaticResource Wrap}"/>
              </DataGrid.Columns>
            </DataGrid>
          </Border>
        </Grid>
      </TabItem>
    </TabControl>
    <Border Grid.Row="2" Padding="16,12" Margin="0,8,0,0">
      <Grid>
        <TextBlock x:Name="Note" Foreground="#6B7280" VerticalAlignment="Center" FontSize="12"/>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
          <Button x:Name="BtnExport" Content="Export JSON" Style="{DynamicResource Btn}" Margin="0,0,8,0"/>
          <Button x:Name="BtnClose" Content="Close" Style="{DynamicResource BtnAccent}" IsCancel="True" MinWidth="100"/>
        </StackPanel>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

function ConvertTo-FieldRows {
    param($Dictionary)
    , @($Dictionary.Keys | ForEach-Object { [pscustomobject]@{ Field = $_; Value = [string]$Dictionary[$_] } } | Where-Object { $_.Value -ne '' })
}

# Fill the details window from a detail object.
function Set-DetailWindowContent {
    param([System.Windows.Window]$Window, [object]$Detail)
    $Window.FindName('Title').Text = $Detail.Name
    $Window.FindName('Subtitle').Text = ('{0}   |   {1}   |   {2}' -f $Detail.Overview.Kind, $Detail.Overview.Platform, $Detail.Overview.Status)
    $Window.FindName('OvGrid').ItemsSource = ConvertTo-FieldRows $Detail.Overview
    $Window.FindName('ShGrid').ItemsSource = ConvertTo-FieldRows $Detail.Sharing
    $tools = @($Detail.McpServers | ForEach-Object { [pscustomobject]@{ Kind = 'MCP server'; Name = $_.Name; Type = $_.Type; Authentication = $_.Authentication; Approval = $_.Approval; Description = $_.Description } }) +
             @($Detail.Tools | ForEach-Object { [pscustomobject]@{ Kind = 'Tool'; Name = $_.Name; Type = $_.Type; Authentication = $_.Authentication; Approval = $_.Approval; Description = $_.Description } })
    $Window.FindName('ToolGrid').ItemsSource = $tools
    $Window.FindName('TabTools').Header = "Tools and MCP ($($tools.Count))"
    $data = @($Detail.DataSources | ForEach-Object { [pscustomobject]@{ Kind = 'Data source'; Value = $_ } }) +
            @($Detail.Capabilities | ForEach-Object { [pscustomobject]@{ Kind = 'Capability'; Value = $_ } }) +
            @($Detail.ConnectedAgents | ForEach-Object { [pscustomobject]@{ Kind = 'Connected agent'; Value = $_ } }) +
            @($Detail.Endpoints | ForEach-Object { [pscustomobject]@{ Kind = 'Endpoint'; Value = $_ } })
    $Window.FindName('DataGrid2').ItemsSource = $data
    $Window.FindName('TabData').Header = "Data ($($data.Count))"
    $perms = @($Detail.Permissions)
    $Window.FindName('PermGrid').ItemsSource = $perms
    $Window.FindName('TabPerms').Header = "Permissions ($($perms.Count))"
    $Window.FindName('IdGrid').ItemsSource = ConvertTo-FieldRows $Detail.Identity
    $Window.FindName('UsGrid').ItemsSource = ConvertTo-FieldRows $Detail.Usage
    $Window.FindName('RiskGrid').ItemsSource = ConvertTo-FieldRows $Detail.Risk
    $riskSeverity = $Detail.Risk['Severity']
    $Window.FindName('TabRisk').Header = if ($riskSeverity) { "Risk ($riskSeverity)" } else { 'Risk' }
    $noPerms = if ($perms.Count -eq 0) { 'No permissions found for the agent identity or its blueprint.' } else { '' }
    $Window.FindName('Note').Text = $noPerms
}

# Some actions need a scope the console does not ask for at sign-in (reading the audit log or groups, writing agent identity sponsors); ask only when used.
function Test-GraphScope { param([string]$Scope) @((Get-MgContext).Scopes) -contains $Scope }
function Request-GraphScope {
    param([string]$Scope)
    $context = Get-MgContext
    $connect = @{ Scopes = @(@($context.Scopes) + $Scope | Select-Object -Unique); NoWelcome = $true }
    if ($context.TenantId) { $connect['TenantId'] = $context.TenantId }
    if ($script:ClientId) { $connect['ClientId'] = $script:ClientId }
    try { Connect-GraphSession -Connect $connect }
    catch {
        throw ('{0} If no consent page appeared, {1} needs an administrator''s consent: a Global Administrator or Privileged Role Administrator can grant it to the Microsoft Graph Command Line Tools app, or to your own app registration used with -ClientId.' -f $_.Exception.Message, $Scope)
    }
}

# The callback a long read reports through: it shows the message, if any, in the note and lets the window repaint. A closure
# cannot see $script: variables, so it is handed the note and the dispatcher.
function New-UiPump {
    param($Note, $Dispatcher)
    { param($m) if ($m) { $Note.Text = $m }; $Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }.GetNewClosure()
}

# Fill the pane under the events with everything known about the highlighted one.
function Update-AiDetailPane {
    param([System.Windows.Window]$Window)
    $item = $Window.FindName('AiGrid').SelectedItem
    $Window.FindName('AiDetailGrid').ItemsSource = @(if ($item) { Get-AiActivityDetailRows $item })
    $Window.FindName('BtnAiConv').IsEnabled = [bool]($item -and $item.Conversation) -or [bool]$Window.Tag.Conv
}

# Show the AI activity of one grid row in the details window; -Load reads (or refreshes) the audit log first.
function Update-AiActivityTab {
    param([System.Windows.Window]$Window, [object]$Row, [switch]$Load)
    $note = $Window.FindName('AiNote'); $grid = $Window.FindName('AiGrid'); $btn = $Window.FindName('BtnAiLoad')
    if ($Load) {
        try {
            $days = [int]$Window.FindName('AiDaysBox').SelectedItem.Tag
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            if (-not (Test-GraphScope 'AuditLogsQuery.Read.All')) { $note.Text = 'Granting audit log read access: finish the sign-in window...'; & $script:ctx.Pump; Request-GraphScope 'AuditLogsQuery.Read.All' }
            $pump = New-UiPump -Note $note -Dispatcher $script:w.Dispatcher
            $info = if ($script:ctx.InfoTable) { $script:ctx.InfoTable } else { Get-AgentInfoTable }
            $null = Get-AiActivityData -Days $days -InfoTable $info -Packages @($script:ctx.Rows | ForEach-Object { $_.Package }) -OnWait $pump -Refresh
        } catch {
            $note.Text = 'Could not read the audit log: ' + $_.Exception.Message + ' (needs the AuditLogsQuery.Read.All permission and a Purview audit role).'
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    $cache = $script:AiActivityCache
    $convButton = $Window.FindName('BtnAiConv')
    if (-not $cache) { $grid.ItemsSource = @(); $note.Text = 'Not loaded yet. Choose a period and press "Load from Purview audit".'; Update-AiDetailPane -Window $Window; return }
    if ($Window.Tag.MineAt -ne $cache.At) {
        $Window.Tag.Mine = @($cache.Activities | Where-Object { $_.TitleId -eq $Row.Id } | Sort-Object Time -Descending)
        $Window.Tag.MineAt = $cache.At
    }
    $mine = $Window.Tag.Mine
    $high = @($mine | Where-Object { $_.Risk -eq 'High' }).Count; $med = @($mine | Where-Object { $_.Risk -eq 'Medium' }).Count
    $conv = [string]$Window.Tag.Conv
    if ($conv) {
        $shown = @($mine | Where-Object { $_.Conversation -eq $conv } | Sort-Object Time)
        $convButton.Content = 'All events'
    } else {
        $shown = @(if ($Window.FindName('AiRiskyOnly').IsChecked) { $mine | Where-Object { $_.Risk -ne 'None' } } else { $mine })
        $convButton.Content = 'Whole conversation'
    }
    $grid.ItemsSource = $shown
    $Window.FindName('TabAi').Header = if ($high) { "AI activity ($high high)" } elseif ($med) { "AI activity ($med medium)" } else { 'AI activity' }
    $note.Text = if ($conv) { "Conversation {0}: {1} event(s), oldest first. Select one for its detail." -f $conv.Substring(0, [Math]::Min(8, $conv.Length)), $shown.Count }
                 elseif ($mine.Count) { "{0} event(s) in the last {1} days: {2} high, {3} medium. Last: {4:yyyy-MM-dd HH:mm}. Select an event for its detail. Risk comes from audit signals, not Insider Risk Management." -f $mine.Count, $cache.Days, $high, $med, $mine[0].Time }
                 else { "No AI activity found for this agent in the last $($cache.Days) days." }
    Update-AiDetailPane -Window $Window
}
# Build the details window (not yet shown) for one grid row.
$EndpointAiXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Endpoint AI" Width="1240" Height="760" MinWidth="900" MinHeight="520" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="250"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Endpoint AI: local agents and shadow AI"/>
        <TextBlock x:Name="EpSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Loading..."/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnEpExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the rows shown as CSV or JSON."/>
        <Button x:Name="BtnEpLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Read the endpoint telemetry again from Microsoft Defender Advanced Hunting."/>
        <Button x:Name="BtnEpUnblock" Content="Remove block" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" IsEnabled="False" ToolTip="Delete the Defender rule that blocks the selected tool on its device. Files already quarantined stay quarantined until restored in Microsoft Defender."/>
        <Button x:Name="BtnEpBlock" Content="Block on this device..." DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" IsEnabled="False" ToolTip="Have Microsoft Defender stop and quarantine the selected tool's files on this device only, each time they appear."/>
        <ComboBox x:Name="EpDaysBox" DockPanel.Dock="Right" SelectedIndex="2" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="How much endpoint telemetry to read. Defender keeps about 30 days.">
          <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <CheckBox x:Name="EpRiskyOnly" Content="Risky only" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show only tools rated High or Medium."/>
        <TextBlock x:Name="EpNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="EpGrid" Grid.Row="2" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Tool" Binding="{Binding Tool}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="130" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Device" Binding="{Binding Device}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="User" Binding="{Binding User}" Width="110" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="70">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Risk}" Value="High"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Risk}" Value="Medium"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="100" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Blocked" Binding="{Binding Blocked}" Width="80" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Last seen" Binding="{Binding LastSeen, StringFormat=yyyy-MM-dd HH:mm}" Width="130" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Why" Binding="{Binding Why}" Width="2.4*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Seen by" Binding="{Binding Sources}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="EpDetailGrid" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="120" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
  </Grid>
</Window>
'@

# Fill the window from the data it holds, or read the data first (-Load).
function Update-EndpointAiWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('EpNote'); $grid = $Window.FindName('EpGrid'); $btn = $Window.FindName('BtnEpLoad'); $summary = $Window.FindName('EpSummary')
    if ($Load) {
        try {
            $days = [int]$Window.FindName('EpDaysBox').SelectedItem.Tag
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            $Window.Tag = Get-EndpointAiData -Days $days -OnStatus $pump
        } catch {
            $note.Text = 'Could not read endpoint telemetry: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    $data = $Window.Tag
    if (-not $data) { $grid.ItemsSource = @(); $note.Text = 'Not loaded yet. Press Refresh.'; return }
    $all = @($data.Rows)
    $rows = @(if ($Window.FindName('EpRiskyOnly').IsChecked) { $all | Where-Object { $_.Risk -in 'High', 'Medium' } } else { $all })
    $grid.ItemsSource = $rows
    $onboarded = [int]$data.Coverage['Onboarded']; $devices = [int](@($data.Coverage.Values) | Measure-Object -Sum).Sum
    $summary.Text = ("{0} AI tool(s) on {1} device(s): {2} high risk, {3} medium. {4} of {5} device(s) are onboarded to Defender for Endpoint; the others cannot be inspected." -f
        $all.Count, @($all | ForEach-Object { $_.Device } | Get-Distinct).Count, @($all | Where-Object { $_.Risk -eq 'High' }).Count, @($all | Where-Object { $_.Risk -eq 'Medium' }).Count, $onboarded, $devices)
    $note.Text = if ($rows.Count) { "Last {0} days. Select a row for the evidence. Prompts and credentials in command lines are hidden. Alerts name the device, not the process, so one counts against a tool only when it fired within 15 minutes of that tool running." -f $data.Days }
                 else { 'No AI tool found on the onboarded devices for this period.' }
    if ($rows.Count) { $grid.SelectedIndex = 0 }
    $Window.FindName('EpDetailGrid').ItemsSource = @(if ($grid.SelectedItem) { Get-EndpointAiDetailRows $grid.SelectedItem })
    Update-EndpointAiButtons -Window $Window
}

# Which of the block buttons apply to the selected row.
function Update-EndpointAiButtons {
    param([System.Windows.Window]$Window)
    $row = $Window.FindName('EpGrid').SelectedItem
    $block = $Window.FindName('BtnEpBlock'); $unblock = $Window.FindName('BtnEpUnblock')
    if (-not $row) { $block.IsEnabled = $false; $unblock.IsEnabled = $false; return }
    $why = Test-LocalAgentBlockable $row
    $block.IsEnabled = (-not $why) -and ($row.Blocked -ne 'Blocked')
    $block.ToolTip = if ($why) { "Cannot be blocked: $why" } elseif ($row.Blocked -eq 'Blocked') { 'Already blocked on this device.' } else { 'Have Microsoft Defender stop and quarantine this tool''s files on this device only, each time they appear.' }
    $unblock.IsEnabled = ($row.Blocked -eq 'Blocked')
}

# Block the selected tool on its device, or remove that block. Asks first, naming the files Defender will quarantine.
function Invoke-EndpointAiBlockAction {
    param([System.Windows.Window]$Window, [ValidateSet('Block', 'Unblock')][string]$Mode)
    $row = $Window.FindName('EpGrid').SelectedItem
    if (-not $row) { return }
    $note = $Window.FindName('EpNote')
    $pump = { $Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }
    try {
        if (-not (Test-GraphScope 'CustomDetection.ReadWrite.All')) {
            $note.Text = 'Granting access to Defender custom detections: finish the sign-in window...'; & $pump
            Request-GraphScope 'CustomDetection.ReadWrite.All'
        }
    } catch { $note.Text = 'Sign-in failed: ' + $_.Exception.Message; return }
    if ($Mode -eq 'Block') {
        $why = Test-LocalAgentBlockable $row
        if ($why) { [void][Windows.MessageBox]::Show("$($row.Tool) on $($row.Device) cannot be blocked.`n`n$why", 'Block', 'OK', 'Information'); return }
        $files = @(Get-LocalAgentBlockPaths $row)
        $list = (($files | Select-Object -First 8 | ForEach-Object { "  $_" }) -join "`n") + $(if ($files.Count -gt 8) { "`n  ... and $($files.Count - 8) more" } else { '' })
        $caution = Get-LocalAgentBlockWarning $row
        $text = "Block $($row.Tool) on $($row.Device)?`n`nMicrosoft Defender will stop and quarantine these files on that device, and do so again whenever they appear (an update into a new version folder is covered). Other devices are not affected.`n`n$list`n`n$(if ($caution) { "$caution`n`n" })Removing the block stops further quarantines, but files already quarantined stay quarantined until restored in Microsoft Defender."
        if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
        if ($script:ctx) { & $script:ctx.NewLogPath 'block-local-agent' }
        $note.Text = "Creating the block rule for $($row.Tool) on $($row.Device)..."; & $pump
        $rec = @(Invoke-LocalAgentBlock -Rows @($row) -PassThru)[0]
        if ($rec.Result -eq 'Done') { $row.Blocked = 'Blocked'; $note.Text = "Blocked. Defender runs the rule within the hour and then stops and quarantines the files of $($row.Tool) on $($row.Device)." }
        elseif ($rec.Result -eq 'Failed') { $note.Text = 'The block failed.'; [void][Windows.MessageBox]::Show($rec.Error, 'Block failed', 'OK', 'Warning') }
        else { $note.Text = [string]$rec.Error }
    } else {
        $text = "Remove the block on $($row.Tool) on $($row.Device)?`n`nDefender stops quarantining its files. Files already quarantined stay quarantined until restored in Microsoft Defender."
        if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        if ($script:ctx) { & $script:ctx.NewLogPath 'unblock-local-agent' }
        $rule = [pscustomobject]@{ id = (Get-LocalAgentBlockId -ToolKey $row.ToolKey -DeviceId $row.DeviceId); displayName = (Get-LocalAgentBlockName $row) }
        $rec = @(Invoke-LocalAgentUnblock -Rules @($rule) -PassThru)[0]
        if ($rec.Result -eq 'Done') { $row.Blocked = ''; $note.Text = "The block on $($row.Tool) on $($row.Device) is removed. Files already quarantined stay quarantined until restored in Microsoft Defender." }
        else { $note.Text = 'Could not remove the block.'; [void][Windows.MessageBox]::Show([string]$rec.Error, 'Remove block failed', 'OK', 'Warning') }
    }
    $Window.FindName('EpGrid').Items.Refresh()
    Update-EndpointAiButtons -Window $Window
    $Window.FindName('EpDetailGrid').ItemsSource = @(Get-EndpointAiDetailRows $row)
}

function New-EndpointAiWindow {
    param([System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($EndpointAiXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:epWindow = $d
    $d.FindName('BtnEpLoad').Add_Click({ Update-EndpointAiWindow -Window $script:epWindow -Load })
    $d.FindName('BtnEpBlock').Add_Click({ Invoke-EndpointAiBlockAction -Window $script:epWindow -Mode Block })
    $d.FindName('BtnEpUnblock').Add_Click({ Invoke-EndpointAiBlockAction -Window $script:epWindow -Mode Unblock })
    $d.FindName('EpRiskyOnly').Add_Click({ Update-EndpointAiWindow -Window $script:epWindow })
    $d.FindName('EpGrid').Add_SelectionChanged({
        $item = $script:epWindow.FindName('EpGrid').SelectedItem
        $script:epWindow.FindName('EpDetailGrid').ItemsSource = @(if ($item) { Get-EndpointAiDetailRows $item })
        Update-EndpointAiButtons -Window $script:epWindow
    })
    $d.FindName('BtnEpExport').Add_Click({
        $shown = @($script:epWindow.FindName('EpGrid').ItemsSource)
        if ($shown.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'endpoint-ai.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($shown | Select-Object Tool, Vendor, Category, Device, User, Version, Status, Blocked, Risk, Why, Runs, Sources, FirstSeen, LastSeen)
        Export-Rows -Rows $out -Path $dlg.FileName
    })
    $d.Add_ContentRendered({ if (-not $script:epWindow.Tag) { Update-EndpointAiWindow -Window $script:epWindow -Load } })
    $d
}

$CaCheckXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Conditional Access check" Width="1240" Height="760" MinWidth="860" MinHeight="480" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="250"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Is Conditional Access really stopping these agents?"/>
        <TextBlock x:Name="CaSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,9" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnCaLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" VerticalAlignment="Center" ToolTip="Read the policies, the agents' Entra risk and their sign-ins again, and ask Entra's What If evaluator."/>
        <Button x:Name="BtnCaLogs" Content="Add sign-in logs" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" VerticalAlignment="Center" Visibility="Collapsed" ToolTip="Grant AuditLog.Read.All, to see which policy caused each denial, what report-only policies would have blocked, and when policies changed. It needs an administrator's consent."/>
        <TextBlock x:Name="CaNote" TextWrapping="Wrap" Foreground="#4B5563" VerticalAlignment="Center"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="CaFindings" Grid.Row="2" Style="{StaticResource Grid}" MaxHeight="170" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Across the tenant" Binding="{Binding Level}" Width="140">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="Padding" Value="0,6"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Level}" Value="Problem"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Level}" Value="Warning"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding IsSelected, RelativeSource={RelativeSource AncestorType=DataGridRow}}" Value="True"><Setter Property="Foreground" Value="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="Finding" Binding="{Binding Finding}" Width="*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <DataGrid x:Name="CaGrid" Grid.Row="3" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.5*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Type" Binding="{Binding AgentType}" Width="115" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Entra risk now" Binding="{Binding EntraRisk}" Width="190" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Blocked now (as itself)" Binding="{Binding BlockedNowText}" Width="160" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Verdict" Binding="{Binding Overall}" Width="125">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Overall}" Value="Not covered"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Wrong resources"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="No effect"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Partly"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Report-only"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Possible"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="User policies only"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Would block"><Setter Property="Foreground" Value="#0B6A0B"/></DataTrigger>
                <DataTrigger Binding="{Binding Overall}" Value="Proven"><Setter Property="Foreground" Value="#0B6A0B"/></DataTrigger>
                <DataTrigger Binding="{Binding IsSelected, RelativeSource={RelativeSource AncestorType=DataGridRow}}" Value="True"><Setter Property="Foreground" Value="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridCell}}"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="As itself" Binding="{Binding AsItselfCell}" Width="125" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Own user account" Binding="{Binding OwnAccountCell}" Width="135" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="For a user" Binding="{Binding ForUserCell}" Width="135" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Signed in (30 days)" Binding="{Binding FlowsUsed}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="4" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="CaDetailGrid" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="90" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
  </Grid>
</Window>
'@

# Agents with the worst verdict first and, within a verdict, the ones at the highest risk: those need attention first.
function Get-CaRowsWorstFirst {
    param([object[]]$Rows)
    $rank = @{ high = 0; medium = 1; low = 2 }
    @($Rows | Sort-Object @{ e = { $script:CaKindOrder[$_.Overall] } }, @{ e = { if ($rank.ContainsKey([string]$_.Risk)) { $rank[[string]$_.Risk] } else { 3 } } }, @{ e = { if ($_.FlowsUsed -eq 'None seen') { 1 } else { 0 } } }, Agent)
}

# The catalog can list one agent twice, for example a shared and a published entry, so agents are counted by identity.
function Get-CaDistinctRows {
    param([object[]]$Rows)
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    @(foreach ($r in @($Rows)) { if (-not $r.IdentityId -or $seen.Add([string]$r.IdentityId)) { $r } })
}

# How many agents there are, and how many catalog entries when that differs.
function Format-CaAgentCount {
    param([object[]]$Rows)
    $n = @(Get-CaDistinctRows $Rows).Count
    '{0} agent(s){1}' -f $n, $(if (@($Rows).Count -gt $n) { " in $(@($Rows).Count) catalog entries" } else { '' })
}

# How many agents have each verdict, worst first.
function Format-CaVerdictCounts {
    param([object[]]$Rows)
    (@(Get-CaDistinctRows $Rows | Group-Object Overall | Sort-Object @{ e = { $script:CaKindOrder[$_.Name] } } | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name.ToLowerInvariant() }) -join ', ')
}

# The Conditional Access check as a page: one row per agent, and the policies behind the selected one. -Report fills it from a
# report already read; otherwise Update-CaCheckWindow -Load reads one.
function New-CaCheckWindow {
    param([object]$Report, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($CaCheckXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:caWindow = $d
    $d.FindName('CaGrid').Add_SelectionChanged({
        $item = $script:caWindow.FindName('CaGrid').SelectedItem
        $script:caWindow.FindName('CaDetailGrid').ItemsSource = @(if ($item) { Get-AgentCaDetailRows $item })
    })
    $d.FindName('BtnCaLoad').Add_Click({ Update-CaCheckWindow -Window $script:caWindow -Load })
    $d.FindName('BtnCaLogs').Add_Click({
        $note = $script:caWindow.FindName('CaNote')
        try { $note.Text = 'Granting read access to the sign-in logs: finish the sign-in window...'; Request-GraphScope 'AuditLog.Read.All'; Update-CaCheckWindow -Window $script:caWindow -Load }
        catch { $note.Text = 'Could not add the sign-in logs: ' + $_.Exception.Message }
    })
    if ($Report) { $d.Tag = $Report; Update-CaCheckWindow -Window $d }
    $d
}

# Fill the page from the report it holds, or read one first (-Load) for the agents in $script:caState: the ticked agents that
# have an Entra identity, or every agent that has one.
function Update-CaCheckWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('CaNote'); $grid = $Window.FindName('CaGrid'); $btn = $Window.FindName('BtnCaLoad')
    if ($Load) {
        $all = @($script:caState.Packages); $only = @($script:caState.OnlyIds | Where-Object { $_ })
        $picked = @(if ($only.Count) { $all | Where-Object { $only -contains [string]$_.id } } else { $all })
        $targets = @($picked | Where-Object { $_.agentIdentityId })
        if ($targets.Count -eq 0) {
            $Window.Tag = $null; $grid.ItemsSource = @(); $Window.FindName('CaDetailGrid').ItemsSource = @(); $Window.FindName('CaFindings').ItemsSource = @()
            $Window.FindName('CaSummary').Text = ''
            $note.Text = if ($only.Count) { 'The ticked agents have no Entra identity, so Conditional Access for agents cannot apply to them.' } else { 'No agent in the catalog has an Entra identity.' }
            return
        }
        try {
            $btn.IsEnabled = $false
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            if (-not (Test-GraphScope 'Policy.Read.All')) { & $pump 'Granting read access to Conditional Access: finish the sign-in window...'; Request-GraphScope 'Policy.Read.All' }
            if (-not ((Test-GraphScope 'IdentityRiskyAgent.Read.All') -or (Test-GraphScope 'IdentityRiskyAgent.ReadWrite.All'))) { & $pump 'Granting read access to agent risk: finish the sign-in window...'; Request-GraphScope 'IdentityRiskyAgent.Read.All' }
            if (-not (Test-GraphScope 'ThreatHunting.Read.All')) { & $pump 'Granting read access to agent sign-ins: finish the sign-in window...'; Request-GraphScope 'ThreatHunting.Read.All' }
            $Window.Tag = Get-AgentCaReport -Packages $picked -OnProgress $pump -WithUnlistedAgentUsers:(-not $only.Count)
        } catch {
            $note.Text = 'Could not check Conditional Access: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true }
    }
    $Report = $Window.Tag
    if (-not $Report) { $grid.ItemsSource = @(); $note.Text = 'Not checked yet. Press Refresh.'; return }
    $rows = Get-CaRowsWorstFirst $Report.Rows
    $Window.FindName('CaSummary').Text = ("{0}: {1}. {2} of {3} Conditional Access policies target agent identities and {4} target agent users." -f (Format-CaAgentCount $rows), (Format-CaVerdictCounts $rows), $Report.AgentPolicies, $Report.PolicyCount, $Report.AgentUserPolicies)
    $notes = New-Object 'System.Collections.Generic.List[string]'
    foreach ($gap in @($Report.Gaps)) { if ($gap) { $notes.Add("Could not read $gap") } }
    $note.Text = ($notes -join ' ')
    $Window.FindName('BtnCaLogs').Visibility = $(if ($Report.HasAuditLog) { 'Collapsed' } else { 'Visible' })
    $Window.FindName('CaFindings').ItemsSource = @($Report.Findings)
    $grid.ItemsSource = $rows
    if ($rows.Count) { $grid.SelectedIndex = 0 }
}

$AgentUsersXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Agent users" Width="1240" Height="700" MinWidth="900" MinHeight="480" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Who uses which agent"/>
        <TextBlock x:Name="AuSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Loading..."/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnAuExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the rows shown as CSV or JSON, with the counts for 7, 14 and 30 days."/>
        <Button x:Name="BtnAuLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Read the interactions and licenses again."/>
        <TextBox x:Name="AuSearch" DockPanel.Dock="Right" Width="200" Height="30" Margin="12,0,0,0" VerticalContentAlignment="Center" ToolTip="Show only rows whose agent, user or account contains this text."/>
        <CheckBox x:Name="AuUnlicensed" Content="No Agent 365 or E7 license only" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show only users who have neither an Agent 365 nor a Microsoft 365 E7 license."/>
        <ComboBox x:Name="AuDaysBox" DockPanel.Dock="Right" SelectedIndex="2" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show users who interacted with an agent in this period. Defender keeps about 30 days.">
          <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <TextBlock x:Name="AuNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="AuGrid" Grid.Row="2" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.4*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="User" Binding="{Binding User}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Account" Binding="{Binding Upn}" Width="2*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Type" Binding="{Binding Kind}" Width="125" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Interactions" Binding="{Binding Interactions}" Width="95" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Last interaction" Binding="{Binding Last, StringFormat=yyyy-MM-dd HH:mm}" Width="135" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Licensed" Binding="{Binding Licensed}" Width="80">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Licensed}" Value="No"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Licensed}" Value="Yes"><Setter Property="Foreground" Value="#0B6A0B"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="Agent 365 or E7" Binding="{Binding License}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="SKUs" Binding="{Binding LicenseDetail}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="16,8">
      <TextBlock TextWrapping="Wrap" Foreground="#6B7280" Text="Counts are the interactions the audit trail ties to a user and to a catalog agent; Defender keeps about 30 days. A license counts unless its Agent 365 plan is turned off. Licenses assigned through groups are included."/>
    </Border>
  </Grid>
</Window>
'@

# Fill the window from the report it holds, or read the report first (-Load). The report covers every agent, so the ticked agents,
# the period, the license filter and the search only change what is shown; all three periods come from the one read.
function Update-AgentUsersWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('AuNote'); $grid = $Window.FindName('AuGrid'); $btn = $Window.FindName('BtnAuLoad'); $summary = $Window.FindName('AuSummary')
    if ($Load) {
        try {
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            $Window.Tag = Get-AgentUsersReport -Packages $script:auState.Packages -OnStatus $pump
        } catch {
            $note.Text = 'Could not read the agent interactions: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    $report = $Window.Tag
    if (-not $report) { $grid.ItemsSource = @(); $note.Text = 'Not loaded yet. Press Refresh.'; return }
    $days = [int]$Window.FindName('AuDaysBox').SelectedItem.Tag
    $rows = @(Select-ChosenAgentRows -Rows $report.Rows -OnlyIds $script:auState.OnlyIds)
    $inPeriod = @(Select-AgentUserRows -Rows $rows -Days $days)
    $shown = @(Select-AgentUserRows -Rows $rows -Days $days -UnlicensedOnly:([bool]$Window.FindName('AuUnlicensed').IsChecked) -Text $Window.FindName('AuSearch').Text)
    $grid.ItemsSource = $shown
    $s = Get-AgentUserSummary $inPeriod
    $summary.Text = ("Last {0} days: {1} user(s) with {2} agent(s), {3} interaction(s). {4} user(s) have no Agent 365 or E7 license.{5}" -f $days, $s.Users, $s.Agents, $s.Interactions, $s.Unlicensed,
        $(if ($s.OtherAccounts) { " $($s.OtherAccounts) account(s) are not directory users (agent identities or deleted accounts) and need no license." } else { '' }))
    $scope = if ($script:auState.OnlyIds.Count) { "the $($script:auState.OnlyIds.Count) ticked agent(s)" } else { 'any agent' }
    $note.Text = if ($shown.Count) { "{0} row(s){1}." -f $shown.Count, $(if ($script:auState.OnlyIds.Count) { ", limited to $scope" } else { '' }) }
                 else { "No user interacted with $scope in this period, or none matches the filters." }
}

function New-AgentUsersWindow {
    param([System.Windows.Window]$Owner, [object[]]$Packages, [string[]]$OnlyIds)
    $d = [Windows.Markup.XamlReader]::Parse($AgentUsersXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:auWindow = $d
    $script:auState = @{ Packages = @($Packages); OnlyIds = @($OnlyIds | Where-Object { $_ }) }
    $d.FindName('BtnAuLoad').Add_Click({ Update-AgentUsersWindow -Window $script:auWindow -Load })
    $d.FindName('AuDaysBox').Add_SelectionChanged({ Update-AgentUsersWindow -Window $script:auWindow })
    $d.FindName('AuUnlicensed').Add_Click({ Update-AgentUsersWindow -Window $script:auWindow })
    Register-TypingPause $d.FindName('AuSearch') { Update-AgentUsersWindow -Window $script:auWindow }
    $d.FindName('BtnAuExport').Add_Click({
        $shown = @($script:auWindow.FindName('AuGrid').ItemsSource)
        if ($shown.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'agent-users.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($shown | Select-Object Agent, User, Upn, Kind, @{ n = 'Interactions'; e = { $_.Interactions } }, @{ n = 'Last7Days'; e = { $_.N7 } }, @{ n = 'Last14Days'; e = { $_.N14 } }, @{ n = 'Last30Days'; e = { $_.N30 } },
                                        Last, Licensed, License, LicenseDetail)
        Export-Rows -Rows $out -Path $dlg.FileName
    })
    $d.Add_ContentRendered({ if (-not $script:auWindow.Tag) { Update-AgentUsersWindow -Window $script:auWindow -Load } })
    $d
}




$PolicyHitsXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Policy hits" Width="1280" Height="760" MinWidth="960" MinHeight="520" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="230"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Purview policy hits on agents"/>
        <TextBlock x:Name="PhSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Loading..."/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnPhExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the rows shown as CSV or JSON, with the counts for 7, 14 and 30 days."/>
        <Button x:Name="BtnPhLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Read the matches and alerts again."/>
        <Button x:Name="BtnPhAlerts" Content="Defender alerts..." DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="List the Defender alerts that concern agents (Security for AI, Defender for AI Services and others), for the same agents and period."/>
        <TextBox x:Name="PhSearch" DockPanel.Dock="Right" Width="180" Height="30" Margin="12,0,0,0" VerticalContentAlignment="Center" ToolTip="Show only rows whose agent, policy, rule, item or person contains this text."/>
        <CheckBox x:Name="PhAll" Content="Include hits not tied to an agent" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Also list hits that name only a person, so no agent can be named. They are counted in the summary either way."/>
        <ComboBox x:Name="PhDaysBox" DockPanel.Dock="Right" SelectedIndex="2" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show hits in this period. Defender keeps about 30 days.">
          <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <TextBlock x:Name="PhNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="PhGrid" Grid.Row="2" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Policy" Binding="{Binding Policy}" Width="1.7*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Rule" Binding="{Binding Rule}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="What it did" Binding="{Binding Did}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Where" Binding="{Binding Where}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Person" Binding="{Binding User}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Hits" Binding="{Binding Hits}" Width="50" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Last hit" Binding="{Binding Last, StringFormat=yyyy-MM-dd HH:mm}" Width="125" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Tied by" Binding="{Binding Tied}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="PhDetailGrid" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="110" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3.5*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
    <Border Grid.Row="4" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="16,8">
      <TextBlock TextWrapping="Wrap" Foreground="#6B7280" Text="This shows what fired, not which policies are configured for agents. A hit is tied to an agent through the application id it names or through an agent user account; hits that name only a person stay unattributed. Select a row for everything known about it. Insider Risk alerts come through the Microsoft Graph alerts API; Communication Compliance has no source here."/>
    </Border>
  </Grid>
</Window>
'@

# Fill the window from the report it holds, or read the report first (-Load). The report covers every agent, so the ticked agents,
# the period, the unattributed switch and the search only change what is shown; all three periods come from the one read.
function Update-PolicyHitsWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('PhNote'); $grid = $Window.FindName('PhGrid'); $btn = $Window.FindName('BtnPhLoad'); $summary = $Window.FindName('PhSummary'); $detail = $Window.FindName('PhDetailGrid')
    if ($Load) {
        try {
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            $Window.Tag = Get-AgentPolicyHitsReport -Packages $script:phState.Packages -OnStatus $pump
        } catch {
            $note.Text = 'Could not read the policy hits: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    $report = $Window.Tag
    if (-not $report) { $grid.ItemsSource = @(); $detail.ItemsSource = @(); $note.Text = 'Not loaded yet. Press Refresh.'; return }
    $days = [int]$Window.FindName('PhDaysBox').SelectedItem.Tag
    $rows = @(Select-ChosenAgentRows -Rows $report.AllRows -OnlyIds $script:phState.OnlyIds)
    $inPeriod = @(Select-PolicyHitRows -Rows $rows -Days $days)
    $view = Select-PolicyHitView -Rows $rows -Days $days -All:([bool]$Window.FindName('PhAll').IsChecked) -Text $Window.FindName('PhSearch').Text
    $shown = @($view.Rows)
    $grid.ItemsSource = $shown
    $s = Get-PolicyHitSummary $inPeriod
    $tenant = Get-PolicyHitSummary @(Select-PolicyHitRows -Rows $report.AllRows -Days $days)
    $ticked = @($script:phState.OnlyIds)
    $counts = ('{0} DLP rule match(es), {1} DLP alert(s), {2} Insider Risk alert(s)' -f $s.DlpMatches, $s.DlpAlerts, $s.InsiderRisk)
    if ($ticked.Count) {
        $withHits = @($inPeriod | Where-Object { $_.AgentId } | ForEach-Object { $_.AgentId.ToLowerInvariant() } | Get-Distinct)
        $quiet = @($ticked | Where-Object { $withHits -notcontains $_.ToLowerInvariant() } | ForEach-Object { $id = $_; $p = @($script:phState.Packages | Where-Object { [string]$_.id -eq $id })[0]; if ($p) { [string]$p.displayName } else { $id } })
        $summary.Text = ("Last {0} days: {1} hit(s) on {2} of the {3} ticked agent(s): {4}.{5} Across the whole tenant in this period: {6} hit(s), {7} tied to an agent and {8} naming only a person, which cannot be assigned to the ticked agents." -f
            $days, ($s.Total - $s.Unattributed), $s.Agents, $ticked.Count, $counts, $(if ($quiet.Count) { " No hits for: $($quiet -join ', ')." } else { '' }), $tenant.Total, ($tenant.Total - $tenant.Unattributed), $tenant.Unattributed)
    } else {
        $summary.Text = ("Last {0} days: {1} hit(s) on {2} agent(s): {3}. {4} more hit(s) name only a person, so no agent can be named{5}." -f
            $days, ($s.Total - $s.Unattributed), $s.Agents, $counts, $s.Unattributed, $(if ($s.Unattributed -and -not [bool]$Window.FindName('PhAll').IsChecked -and -not $view.Fallback) { ' (tick the box to list them)' } else { '' }))
    }
    $note.Text = if ($report.Note) { $report.Note } elseif ($view.Fallback) { "No hit in this period names an agent, so the {0} row(s) that name only a person are listed." -f $shown.Count } elseif ($shown.Count) { "{0} row(s). Select one for the detail." -f $shown.Count } else { 'Nothing to show for this period and filters.' }
    if ($shown.Count) { $grid.SelectedIndex = 0 }
    $detail.ItemsSource = @(if ($grid.SelectedItem) { Get-PolicyHitDetailRows $grid.SelectedItem })
}

function New-PolicyHitsWindow {
    param([System.Windows.Window]$Owner, [object[]]$Packages, [string[]]$OnlyIds)
    $d = [Windows.Markup.XamlReader]::Parse($PolicyHitsXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:phWindow = $d
    $script:phState = @{ Packages = @($Packages); OnlyIds = @($OnlyIds | Where-Object { $_ }) }
    $d.FindName('BtnPhLoad').Add_Click({ Update-PolicyHitsWindow -Window $script:phWindow -Load })
    $d.FindName('PhDaysBox').Add_SelectionChanged({ Update-PolicyHitsWindow -Window $script:phWindow })
    $d.FindName('PhAll').Add_Click({ Update-PolicyHitsWindow -Window $script:phWindow })
    Register-TypingPause $d.FindName('PhSearch') { Update-PolicyHitsWindow -Window $script:phWindow }
    $d.FindName('PhGrid').Add_SelectionChanged({
        $item = $script:phWindow.FindName('PhGrid').SelectedItem
        $script:phWindow.FindName('PhDetailGrid').ItemsSource = @(if ($item) { Get-PolicyHitDetailRows $item })
    })
    $d.FindName('BtnPhAlerts').Add_Click({
        if ($script:shell) { Show-ShellPage 'alerts'; return }
        $days = [int]$script:phWindow.FindName('PhDaysBox').SelectedItem.Tag
        (New-AgentAlertsWindow -Owner $script:phWindow -Packages $script:phState.Packages -OnlyIds $script:phState.OnlyIds -Days $days).ShowDialog() | Out-Null
    })
    $d.FindName('BtnPhExport').Add_Click({
        $shown = @($script:phWindow.FindName('PhGrid').ItemsSource)
        if ($shown.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'policy-hits.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($shown | Select-Object Agent, Source, Policy, Rule, @{ n = 'WhatItDid'; e = { $_.Did } }, Actions, Severity, Where, Item, ItemPath, User, @{ n = 'ApplicationId'; e = { $_.App } }, @{ n = 'TiedBy'; e = { $_.Tied } },
                                        Hits, @{ n = 'Last7Days'; e = { $_.N7 } }, @{ n = 'Last14Days'; e = { $_.N14 } }, @{ n = 'Last30Days'; e = { $_.N30 } }, Last, Link)
        Export-Rows -Rows $out -Path $dlg.FileName
    })
    $d.Add_ContentRendered({ if (-not $script:phWindow.Tag) { Update-PolicyHitsWindow -Window $script:phWindow -Load } })
    $d
}

$AgentAlertsXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Defender alerts on agents" Width="1280" Height="760" MinWidth="960" MinHeight="520" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="230"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Defender alerts on agents"/>
        <TextBlock x:Name="AaSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Loading..."/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnAaExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the rows shown as CSV or JSON."/>
        <Button x:Name="BtnAaOpen" Content="Open in Defender" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" IsEnabled="False" ToolTip="Open the selected alert in the Microsoft Defender portal."/>
        <Button x:Name="BtnAaRespond" Content="Respond &#9662;" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" IsEnabled="False" ToolTip="Act on the agent the selected alert names: block it, confirm it as compromised, revoke its sessions, block an MCP server for it, or show it in All agents.">
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem Header="Block the agent..."/>
              <MenuItem Header="Confirm as compromised..."/>
              <MenuItem Header="Revoke sessions..."/>
              <MenuItem Header="Block an MCP server for it..."/>
              <MenuItem Header="Show it in All agents"/>
            </ContextMenu>
          </Button.ContextMenu>
        </Button>
        <Button x:Name="BtnAaLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Read the alerts again."/>
        <TextBox x:Name="AaSearch" DockPanel.Dock="Right" Width="180" Height="30" Margin="12,0,0,0" VerticalContentAlignment="Center" ToolTip="Show only alerts whose agent, title, category or source contains this text."/>
        <ComboBox x:Name="AaSevBox" DockPanel.Dock="Right" SelectedIndex="0" Width="150" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show alerts at or above this severity.">
          <ComboBoxItem Content="All severities" Tag="Informational"/><ComboBoxItem Content="Low and above" Tag="Low"/><ComboBoxItem Content="Medium and above" Tag="Medium"/><ComboBoxItem Content="High only" Tag="High"/>
        </ComboBox>
        <ComboBox x:Name="AaDaysBox" DockPanel.Dock="Right" SelectedIndex="2" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Show alerts raised in this period. Defender keeps about 30 days.">
          <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <TextBlock x:Name="AaNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="AaGrid" Grid.Row="2" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Raised" Binding="{Binding Time, StringFormat=yyyy-MM-dd HH:mm}" Width="125" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.4*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Alert" Binding="{Binding Title}" Width="2.4*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="90">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Severity}" Value="High"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Severity}" Value="Medium"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="1.6*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Tied by" Binding="{Binding Via}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="AaDetailGrid" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="110" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3.5*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
    <Border Grid.Row="4" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="16,8">
      <TextBlock TextWrapping="Wrap" Foreground="#6B7280" Text="An alert is listed when it carries the agent as an entity, or names the Azure AI resource a Foundry agent runs on. Defender for AI Services alerts about model deployments name no agent, so they are not listed here; find them in the Defender portal under Incidents and alerts."/>
    </Border>
  </Grid>
</Window>
'@

# Fill the window from the alerts it holds, or read them first (-Load). The period, severity and search only change what is shown.
function Update-AgentAlertsWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('AaNote'); $grid = $Window.FindName('AaGrid'); $btn = $Window.FindName('BtnAaLoad'); $summary = $Window.FindName('AaSummary'); $detail = $Window.FindName('AaDetailGrid')
    if ($Load) {
        try {
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            $Window.Tag = @(Get-AgentDefenderAlerts -Packages $script:aaState.Packages -OnStatus $pump)
        } catch {
            $note.Text = 'Could not read the alerts: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    if ($null -eq $Window.Tag) { $grid.ItemsSource = @(); $detail.ItemsSource = @(); $note.Text = 'Not loaded yet. Press Refresh.'; return }
    $days = [int]$Window.FindName('AaDaysBox').SelectedItem.Tag
    $sev = [string]$Window.FindName('AaSevBox').SelectedItem.Tag
    $inPeriod = @(Select-AgentAlertRows -Rows $Window.Tag -Days $days -OnlyIds $script:aaState.OnlyIds)
    $shown = @(Select-AgentAlertRows -Rows $Window.Tag -Days $days -MinSeverity $sev -OnlyIds $script:aaState.OnlyIds -Text $Window.FindName('AaSearch').Text)
    $grid.ItemsSource = $shown
    $by = { param($s) @($inPeriod | Where-Object { $_.Severity -eq $s }).Count }
    $scope = if ($script:aaState.OnlyIds.Count) { "the $($script:aaState.OnlyIds.Count) ticked agent(s)" } else { 'all agents' }
    $summary.Text = ("Last {0} days, {1}: {2} alert(s) on {3} agent(s): {4} high, {5} medium, {6} low, {7} informational." -f $days, $scope, $inPeriod.Count,
        @($inPeriod | ForEach-Object { if ($_.AgentId) { $_.AgentId } else { $_.Agent } } | Get-Distinct).Count, (& $by 'High'), (& $by 'Medium'), (& $by 'Low'), (& $by 'Informational'))
    $outside = @($inPeriod | Where-Object { -not $_.InInventory }).Count
    $note.Text = if ($shown.Count) { "{0} alert(s) shown.{1}" -f $shown.Count, $(if ($outside) { " $outside name an agent Defender's inventory does not list." } else { '' }) } else { 'No alert matches this period and these filters.' }
    if ($shown.Count) { $grid.SelectedIndex = 0 }
    $detail.ItemsSource = @(if ($grid.SelectedItem) { Get-AgentAlertDetailRows $grid.SelectedItem })
    $Window.FindName('BtnAaOpen').IsEnabled = [bool]($grid.SelectedItem -and $grid.SelectedItem.Link)
    $Window.FindName('BtnAaRespond').IsEnabled = [bool]($grid.SelectedItem -and $grid.SelectedItem.AgentId -and $script:ctx)
}

function New-AgentAlertsWindow {
    param([System.Windows.Window]$Owner, [object[]]$Packages, [string[]]$OnlyIds, [int]$Days = 30)
    $d = [Windows.Markup.XamlReader]::Parse($AgentAlertsXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:aaWindow = $d
    $script:aaState = @{ Packages = @($Packages); OnlyIds = @($OnlyIds | Where-Object { $_ }) }
    $box = $d.FindName('AaDaysBox')
    for ($i = 0; $i -lt $box.Items.Count; $i++) { if ([int]$box.Items[$i].Tag -eq $Days) { $box.SelectedIndex = $i } }
    $d.FindName('BtnAaLoad').Add_Click({ Update-AgentAlertsWindow -Window $script:aaWindow -Load })
    $d.FindName('AaDaysBox').Add_SelectionChanged({ Update-AgentAlertsWindow -Window $script:aaWindow })
    $d.FindName('AaSevBox').Add_SelectionChanged({ Update-AgentAlertsWindow -Window $script:aaWindow })
    Register-TypingPause $d.FindName('AaSearch') { Update-AgentAlertsWindow -Window $script:aaWindow }
    $d.FindName('AaGrid').Add_SelectionChanged({
        $item = $script:aaWindow.FindName('AaGrid').SelectedItem
        $script:aaWindow.FindName('AaDetailGrid').ItemsSource = @(if ($item) { Get-AgentAlertDetailRows $item })
        $script:aaWindow.FindName('BtnAaOpen').IsEnabled = [bool]($item -and $item.Link)
        $script:aaWindow.FindName('BtnAaRespond').IsEnabled = [bool]($item -and $item.AgentId -and $script:ctx)
    })
    $respond = $d.FindName('BtnAaRespond')
    $respond.Add_Click({ $b = $script:aaWindow.FindName('BtnAaRespond'); $b.ContextMenu.PlacementTarget = $b; $b.ContextMenu.Placement = 'Bottom'; $b.ContextMenu.IsOpen = $true })
    $respond.ContextMenu.Items[0].Add_Click({ Invoke-AlertResponse block })
    $respond.ContextMenu.Items[1].Add_Click({ Invoke-AlertResponse compromise })
    $respond.ContextMenu.Items[2].Add_Click({ Invoke-AlertResponse revoke })
    $respond.ContextMenu.Items[3].Add_Click({ Invoke-AlertResponse mcp })
    $respond.ContextMenu.Items[4].Add_Click({ Invoke-AlertResponse show })
    $d.FindName('BtnAaOpen').Add_Click({
        $item = $script:aaWindow.FindName('AaGrid').SelectedItem
        if ($item -and $item.Link) { Start-Process $item.Link }
    })
    $d.FindName('BtnAaExport').Add_Click({
        $shown = @($script:aaWindow.FindName('AaGrid').ItemsSource)
        if ($shown.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'defender-alerts-on-agents.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($shown | Select-Object @{ n = 'Raised'; e = { $_.Time } }, Agent, @{ n = 'Alert'; e = { $_.Title } }, Severity, Category, Source, @{ n = 'TiedBy'; e = { $_.Via } }, InInventory, AlertId, Link)
        Export-Rows -Rows $out -Path $dlg.FileName
    })
    $d.Add_ContentRendered({ if ($null -eq $script:aaWindow.Tag) { Update-AgentAlertsWindow -Window $script:aaWindow -Load } })
    $d
}

$McpAccessXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="MCP access" Width="1320" Height="800" MinWidth="980" MinHeight="540" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="220"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="MCP servers and tools used by agents"/>
        <TextBlock x:Name="McSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Loading..."/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnMcExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the rows shown as CSV or JSON."/>
        <Button x:Name="BtnMcLoad" Content="Refresh" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Read the permissions, the agents' MCP servers, the tool calls and the Conditional Access policies again."/>
        <TextBox x:Name="McSearch" DockPanel.Dock="Right" Width="180" Height="30" Margin="12,0,0,0" VerticalContentAlignment="Center" ToolTip="Show only rows whose agent, server, tools, permission or block contains this text."/>
        <ComboBox x:Name="McShowBox" DockPanel.Dock="Right" SelectedIndex="0" Width="210" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Which rows to show.">
          <ComboBoxItem Content="Everything" Tag="All"/><ComboBoxItem Content="Permission, but not used" Tag="Unused"/><ComboBoxItem Content="Used in this period" Tag="Used"/><ComboBoxItem Content="Blocked or report-only" Tag="Blocked"/>
        </ComboBox>
        <ComboBox x:Name="McDaysBox" DockPanel.Dock="Right" SelectedIndex="2" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="The period for calls and for 'not used'. Defender keeps about 30 days.">
          <ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <TextBlock x:Name="McNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="McGrid" Grid.Row="2" Style="{StaticResource Grid}" SelectionMode="Extended">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="MCP server" Binding="{Binding Server}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Permission" Binding="{Binding Permission}" Width="105" ElementStyle="{StaticResource Wrap}"/>
        <DataGridCheckBoxColumn Header="Set up" Binding="{Binding Declared, Mode=OneWay}" Width="66"/>
        <DataGridTextColumn Header="Calls" Binding="{Binding Calls}" Width="58" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Last call" Binding="{Binding LastCall, StringFormat=yyyy-MM-dd HH:mm}" Width="125" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Tools called" Binding="{Binding Tools}" Width="1.6*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Block" Binding="{Binding Block}" Width="105">
          <DataGridTextColumn.ElementStyle>
            <Style TargetType="TextBlock">
              <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/><Setter Property="TextWrapping" Value="Wrap"/>
              <Style.Triggers>
                <DataTrigger Binding="{Binding Block}" Value="Blocked"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
                <DataTrigger Binding="{Binding Block}" Value="Partly blocked"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
                <DataTrigger Binding="{Binding Block}" Value="Report-only"><Setter Property="Foreground" Value="#1D4ED8"/></DataTrigger>
              </Style.Triggers>
            </Style>
          </DataGridTextColumn.ElementStyle>
        </DataGridTextColumn>
        <DataGridTextColumn Header="Note" Binding="{Binding Note}" Width="1.8*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="McDetailGrid" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="100" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Item" Binding="{Binding Item}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Info" Binding="{Binding Info}" Width="3.5*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
    <Border Grid.Row="4" Background="White" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="16,10">
      <DockPanel>
        <Button x:Name="BtnMcBlock" Content="Block..." DockPanel.Dock="Right" Style="{DynamicResource BtnDanger}" MinWidth="110" Margin="10,0,0,0" IsEnabled="False" ToolTip="Block the selected agents from the selected MCP servers with a Conditional Access policy for each server."/>
        <Button x:Name="BtnMcReport" Content="Block in report-only..." DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" IsEnabled="False" ToolTip="Set the same block in report-only mode: nothing is blocked, and Entra's sign-in logs record what would have been."/>
        <Button x:Name="BtnMcUnblock" Content="Remove block" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" IsEnabled="False" ToolTip="Take the selected agents out of the block policies this tool made for those servers."/>
        <Button x:Name="BtnMcRemovePerm" Content="Remove permission..." DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" IsEnabled="False" ToolTip="Remove the selected agents' Entra permission for the selected servers, through the narrowest grant that reaches each agent."/>
        <Button x:Name="BtnMcSetServers" Content="Set servers..." DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" IsEnabled="False" ToolTip="Choose which MCP servers the agent of the highlighted row may use: grant the ones it lacks and remove the others."/>
        <TextBlock TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#6B7280" Text="Registry status has no public API. A block is a Conditional Access policy for the chosen agents and server; it does not cover an agent acting for a signed-in person, or Copilot Studio agents (Power Platform connectors). Remove permission and Set servers change the agents' Entra grants."/>
      </DockPanel>
    </Border>
  </Grid>
</Window>
'@

# Fill the window from the report it holds, or read it first (-Load). The report covers every agent, so the ticked agents, the
# period, the filter and the search only change what is shown. With agents ticked, applications and blueprints that are not
# catalog agents carry no agent id and drop out, as they do from a report read for those agents.
function Update-McpAccessWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('McNote'); $grid = $Window.FindName('McGrid'); $btn = $Window.FindName('BtnMcLoad'); $summary = $Window.FindName('McSummary'); $detail = $Window.FindName('McDetailGrid')
    if ($Load) {
        try {
            $btn.IsEnabled = $false; $Window.Cursor = [Windows.Input.Cursors]::Wait
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            foreach ($s in 'DelegatedPermissionGrant.Read.All', 'Application.Read.All', 'Policy.Read.All') {
                if (-not (Test-GraphScope $s)) { & $pump "Granting $s`: finish the sign-in window..."; Request-GraphScope $s }
            }
            $Window.Tag = Get-McpAccessReport -Packages $script:mcpState.Packages -OnStatus $pump
        } catch {
            $note.Text = 'Could not read MCP access: ' + $_.Exception.Message
            return
        } finally { $btn.IsEnabled = $true; $Window.Cursor = $null }
    }
    $report = $Window.Tag
    if (-not $report) { $grid.ItemsSource = @(); $detail.ItemsSource = @(); $note.Text = 'Not loaded yet. Press Refresh.'; Update-McpButtons -Window $Window; return }
    $days = [int]$Window.FindName('McDaysBox').SelectedItem.Tag
    $rows = @(Select-ChosenAgentRows -Rows $report.Rows -OnlyIds $script:mcpState.OnlyIds)
    $all = @(Select-McpAccessRows -Rows $rows -Days $days)
    $shown = @(Select-McpAccessRows -Rows $rows -Days $days -Show ([string]$Window.FindName('McShowBox').SelectedItem.Tag) -Text $Window.FindName('McSearch').Text)
    $grid.ItemsSource = $shown
    $s = Get-McpAccessSummary -Rows $all -Days $days
    $scope = if ($script:mcpState.OnlyIds.Count) { "the $($script:mcpState.OnlyIds.Count) ticked agent(s)" } else { 'all agents' }
    $summary.Text = ("Last {0} days, {1}: {2} MCP server(s) across {3} agent(s). {4} agent and server pair(s) hold a permission: {5} used, {6} not used. {7} tool call(s). {8} pair(s) blocked by Conditional Access, {9} in report-only.{10}{11}" -f
        $days, $scope, $s.Servers, $s.Agents, $s.Granted, $s.GrantedUsed, $s.Unused, $s.Calls, $s.Blocked, $s.ReportOnly,
        $(if ($s.Others) { " $($s.Others) blueprint(s) or application(s) that are not catalog agents also hold MCP permissions." } else { '' }),
        $(if ($s.Connectors) { " $($s.Connectors) agent(s) reach MCP servers through Power Platform connectors." } else { '' }))
    $note.Text = if ($shown.Count) { "{0} row(s). Select one or more to block, unblock or remove a permission; Set servers works on the highlighted agent, and the pane below explains it." -f $shown.Count } else { 'Nothing to show for this period and filter.' }
    if ($shown.Count) { $grid.SelectedIndex = 0 }
    $detail.ItemsSource = @(if ($grid.SelectedItem) { Get-McpAccessDetailRows $grid.SelectedItem })
    Update-McpButtons -Window $Window
}

# Which of the block buttons apply to the selected rows.
function Update-McpButtons {
    param([System.Windows.Window]$Window)
    $sel = @($Window.FindName('McGrid').SelectedItems)
    $ok = @($sel | Where-Object { -not $_.CanBlock })
    $block = $Window.FindName('BtnMcBlock'); $report = $Window.FindName('BtnMcReport'); $unblock = $Window.FindName('BtnMcUnblock')
    $block.IsEnabled = @($ok | Where-Object { $_.Block -ne 'Blocked' }).Count -gt 0
    $report.IsEnabled = @($ok | Where-Object { $_.Block -ne 'Report-only' }).Count -gt 0
    $unblock.IsEnabled = @($ok | Where-Object { $_.Block }).Count -gt 0
    $why = @($sel | Where-Object { $_.CanBlock })
    $block.ToolTip = if ($sel.Count -and -not $ok.Count -and $why.Count) { "Cannot be blocked: $($why[0].CanBlock)" } else { 'Block the selected agents from the selected MCP servers with a Conditional Access policy for each server.' }
    $Window.FindName('BtnMcRemovePerm').IsEnabled = @($sel | Where-Object { $_.Kind -eq 'Agent' -and $_.Granted }).Count -gt 0
    $cur = $Window.FindName('McGrid').SelectedItem
    $Window.FindName('BtnMcSetServers').IsEnabled = [bool]($cur -and $cur.Kind -eq 'Agent' -and $cur.AgentId)
}

# Block the selected rows, in either mode, or remove their block. Asks first, naming every agent and server.
function Invoke-McpWindowBlock {
    param([System.Windows.Window]$Window, [ValidateSet('On', 'Report-only', 'Remove')][string]$Mode)
    $grid = $Window.FindName('McGrid'); $note = $Window.FindName('McNote')
    $sel = @($grid.SelectedItems)
    $ready = @($sel | Where-Object { -not $_.CanBlock -and ($Mode -ne 'Remove' -or $_.Block) })
    if ($ready.Count -eq 0) {
        $why = @($sel | Where-Object { $_.CanBlock } | Select-Object -First 3 | ForEach-Object { "$($_.Agent) -> $($_.Server): $($_.CanBlock)" })
        [void][Windows.MessageBox]::Show($(if ($why.Count) { $why -join "`n`n" } else { 'None of the selected rows has a block to remove.' }), 'MCP access', 'OK', 'Information')
        return
    }
    $pump = { $Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }
    try {
        if (-not (Test-GraphScope 'Policy.ReadWrite.ConditionalAccess')) {
            $note.Text = 'Granting write access to Conditional Access: finish the sign-in window...'; & $pump
            Request-GraphScope 'Policy.ReadWrite.ConditionalAccess'
        }
    } catch { $note.Text = 'Sign-in failed: ' + $_.Exception.Message; return }
    $list = (($ready | Select-Object -First 12 | ForEach-Object { "  - {0}  ->  {1}" -f $_.Agent, $_.Server }) -join "`n") + $(if ($ready.Count -gt 12) { "`n  ... and $($ready.Count - 12) more" } else { '' })
    $text = switch ($Mode) {
        'On' { "Block $($ready.Count) agent and MCP server pair(s)?`n`n$list`n`nConditional Access will refuse each agent a token for that server, for its own identity and its agent user accounts. A token already issued stays valid for up to an hour. It does not cover an agent acting on behalf of a signed-in person. Undo last run removes the block." }
        'Report-only' { "Block $($ready.Count) agent and MCP server pair(s) in report-only mode?`n`n$list`n`nReport-only blocks nothing. Entra's sign-in logs record what would have been blocked, so you can check the effect first. Undo last run removes it." }
        default { "Remove the block of $($ready.Count) agent and MCP server pair(s)?`n`n$list`n`nOnly the policies this tool made change; a policy made by hand is left alone." }
    }
    if ($Mode -ne 'Remove' -and @($ready | Where-Object { $_.ServerKey -eq 'agenttools' }).Count) { $text += "`n`nAgent Tools (shared permission) covers every MCP server the shared permission reaches, so those agents lose all of them." }
    if ($sel.Count -gt $ready.Count) { $text += "`n`n$($sel.Count - $ready.Count) selected row(s) cannot be changed and are left out." }
    if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', $(if ($Mode -eq 'On') { 'Warning' } else { 'Question' }), 'No') -ne 'Yes') { return }
    if ($script:ctx) { & $script:ctx.NewLogPath $(if ($Mode -eq 'Remove') { 'mcp-unblock' } else { 'mcp-block' }) }
    $note.Text = 'Updating Conditional Access...'; & $pump
    $target = if ($Mode -eq 'Remove') { '' } else { $Mode }
    $recs = @(Invoke-McpBlockChange -Items @($ready | ForEach-Object { ConvertTo-McpBlockItem -Row $_ -Target $target }) -PassThru)
    try {
        $policies = @(Get-CaPoliciesRaw)
        $Window.Tag.Policies = $policies
        foreach ($r in $Window.Tag.Rows) { Set-McpBlockState -Row $r -Policies $policies }
    } catch { Write-Verbose $_.Exception.Message }
    $done = @($recs | Where-Object { $_.Result -eq 'Done' })
    if ($done.Count) { if ($script:ctx) { $script:ctx.LastRun = $done; & $script:ctx.Summary } }
    $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
    $grid.Items.Refresh()
    $Window.FindName('McDetailGrid').ItemsSource = @(if ($grid.SelectedItem) { Get-McpAccessDetailRows $grid.SelectedItem })
    Update-McpButtons -Window $Window
    $note.Text = ("{0} changed, {1} skipped, {2} failed.{3}" -f $done.Count, @($recs | Where-Object { $_.Result -eq 'Skipped' }).Count, $failed.Count, $(if ($script:OutFile) { " Log: $script:OutFile" } else { '' }))
    if ($failed.Count) {
        $why = (@($failed | Select-Object -First 5 | ForEach-Object { "$($_.Agent) -> $($_.Server): $($_.Error)" }) -join "`n")
        [void][Windows.MessageBox]::Show("$($failed.Count) change(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
    }
    $revoke = @(ConvertTo-McpRevokeTargets $recs | Where-Object { @($_.AgentUsers).Count })
    if ($Mode -eq 'On' -and $revoke.Count) { Invoke-McpWindowRevoke -Window $Window -Targets $revoke }
}

# After an enforced block, offer to end the sessions of the blocked agents' user accounts so the block applies at once.
function Invoke-McpWindowRevoke {
    param([System.Windows.Window]$Window, [object[]]$Targets)
    $note = $Window.FindName('McNote')
    $n = @($Targets | ForEach-Object { $_.AgentUsers }).Count
    $ask = "Also revoke the sessions of the $n agent user account(s) of these agents now?`n`nWithout it the block applies when their current tokens expire, within about an hour. With it, Exchange, SharePoint, Teams and Microsoft Graph refuse those tokens within minutes. An agent identity's own tokens cannot be revoked and expire on their own.`n`nRevoking cannot be undone and needs nothing undone: the agents sign in again, subject to the block."
    if ([Windows.MessageBox]::Show($ask, 'Revoke sessions', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
    $pump = { $Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }
    try { if (-not (Test-GraphScope 'User.RevokeSessions.All')) { $note.Text = 'Granting the right to revoke sessions: finish the sign-in window...'; & $pump; Request-GraphScope 'User.RevokeSessions.All' } }
    catch { $note.Text = 'Sign-in failed: ' + $_.Exception.Message; return }
    $blockLog = $script:OutFile
    if ($script:ctx) { & $script:ctx.NewLogPath 'revoke-sessions' }
    $note.Text = 'Revoking sessions...'; & $pump
    $rv = @(Invoke-AgentSessionRevoke -Targets $Targets -PassThru)
    $failed = @($rv | Where-Object { $_.Result -eq 'Failed' })
    $note.Text += (" Sessions revoked for {0} account(s), {1} failed.{2}" -f @($rv | Where-Object { $_.Result -eq 'Done' }).Count, $failed.Count, $(if ($script:OutFile -and $script:OutFile -ne $blockLog) { " Log: $script:OutFile" } else { '' }))
    if ($failed.Count) { [void][Windows.MessageBox]::Show("$($failed.Count) account(s) could not be revoked:`n`n$(Get-FailureSummary $failed)", 'Revoke sessions', 'OK', 'Warning') }
}

$McpServersXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Set MCP servers" Width="660" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="White" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <StackPanel Margin="28,24,28,22">
    <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937" TextWrapping="Wrap"/>
    <TextBlock Foreground="#4B5563" Margin="0,4,0,12" TextWrapping="Wrap" Text="Tick the MCP servers this agent may use. A ticked server it lacks is granted, and a server it holds that you untick is removed. The next step shows how each change is made, before anything changes."/>
    <Grid Margin="10,0,10,4">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="130"/><ColumnDefinition Width="60"/><ColumnDefinition Width="100"/></Grid.ColumnDefinitions>
      <TextBlock Text="MCP server" Foreground="#6B7280" FontSize="12"/>
      <TextBlock Grid.Column="1" Text="Permission now" Foreground="#6B7280" FontSize="12"/>
      <TextBlock Grid.Column="2" Text="Set up" Foreground="#6B7280" FontSize="12"/>
      <TextBlock Grid.Column="3" Text="Calls (30 days)" Foreground="#6B7280" FontSize="12"/>
    </Grid>
    <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="8" Background="#F9FAFB">
      <ScrollViewer MaxHeight="340" VerticalScrollBarVisibility="Auto"><StackPanel x:Name="Servers" Margin="10,6"/></ScrollViewer>
    </Border>
    <TextBlock x:Name="Note" Foreground="#6B7280" FontSize="12" Margin="0,10,0,0" TextWrapping="Wrap"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,18,0,0">
      <Button x:Name="BtnCancel" Content="Cancel" Style="{DynamicResource Btn}" IsCancel="True" MinWidth="100" Margin="0,0,10,0"/>
      <Button x:Name="BtnOk" Content="Review changes..." Style="{DynamicResource BtnAccent}" MinWidth="150"/>
    </StackPanel>
  </StackPanel>
</Window>
'@

# Build the server list for one agent: a check box per server, ticked where the agent holds a permission, with what it holds, whether
# it sets the server up and its calls. A server with no application of its own can be removed but not granted.
function New-McpServerDialog {
    param([string]$Agent, [object[]]$Entries, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($McpServersXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $d.FindName('Heading').Text = "MCP servers for $Agent"
    $list = $d.FindName('Servers')
    $widths = @([Windows.GridLength]::new(1, [Windows.GridUnitType]::Star), [Windows.GridLength]::new(130), [Windows.GridLength]::new(60), [Windows.GridLength]::new(100))
    foreach ($e in @($Entries)) {
        $g = New-Object Windows.Controls.Grid
        $g.Margin = '0,3'
        foreach ($w in $widths) { $c = New-Object Windows.Controls.ColumnDefinition; $c.Width = $w; $g.ColumnDefinitions.Add($c) }
        $box = New-Object Windows.Controls.CheckBox
        $box.Content = $e.Server; $box.Tag = $e.Key; $box.IsChecked = $e.Held; $box.IsEnabled = $e.Held -or $e.Grantable
        [void]$g.Children.Add($box)
        $cells = @($e.Permission, $(if ($e.Declared) { 'Yes' } else { '' }), [string]$e.Calls)
        for ($i = 0; $i -lt $cells.Count; $i++) {
            $t = New-Object Windows.Controls.TextBlock
            $t.Text = $cells[$i]; $t.Foreground = '#4B5563'
            [Windows.Controls.Grid]::SetColumn($t, $i + 1)
            [void]$g.Children.Add($t)
        }
        [void]$list.Children.Add($g)
    }
    if (@($Entries | Where-Object { -not $_.Held -and -not $_.Grantable }).Count) { $d.FindName('Note').Text = 'A greyed-out server has no application of its own in this tenant, so it cannot be granted.' }
    $script:mcpServerDialog = @{ Window = $d; List = $list }
    $d.FindName('BtnOk').Add_Click({ $script:mcpServerDialog.Window.DialogResult = $true })
    $d
}

# Ask which servers the agent may use. Returns { Servers = the ticked server keys }, or $null when cancelled.
function Read-McpServerChoice {
    param([string]$Agent, [object[]]$Entries, [System.Windows.Window]$Owner)
    $d = New-McpServerDialog -Agent $Agent -Entries $Entries -Owner $Owner
    if (-not $d.ShowDialog()) { return $null }
    [pscustomobject]@{ Servers = @($script:mcpServerDialog.List.Children | ForEach-Object { $_.Children } | Where-Object { $_ -is [Windows.Controls.CheckBox] -and $_.IsChecked } | ForEach-Object { [string]$_.Tag }) }
}

$McpPlanXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Confirm the action" Width="1160" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False"
        WindowStartupLocation="CenterOwner" Background="White" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,5"/></Style>
  </Window.Resources>
  <StackPanel Margin="28,24,28,22">
    <TextBlock Text="Confirm the MCP permission changes" FontSize="18" FontWeight="SemiBold" Foreground="#1F2937"/>
    <TextBlock x:Name="Message" Foreground="#4B5563" Margin="0,4,0,12" TextWrapping="Wrap"/>
    <Border BorderBrush="#E5E7EB" BorderThickness="1" CornerRadius="8">
      <DataGrid x:Name="Plan" MaxHeight="330" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column" GridLinesVisibility="Horizontal"
                HorizontalGridLinesBrush="#F0F1F3" BorderThickness="0" Background="White" RowHeaderWidth="0" CanUserAddRows="False">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="MCP server" Binding="{Binding Server}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Change" Binding="{Binding Change}" Width="70" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="How" Binding="{Binding Lever}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Holder" Binding="{Binding ClientName}" Width="1.1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Scope" Binding="{Binding Scope}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Result" Binding="{Binding Effect}" Width="1.3*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Why" Binding="{Binding Why}" Width="2.4*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
    <CheckBox x:Name="Shared" Margin="0,12,0,0" Visibility="Collapsed"><TextBlock x:Name="SharedText" TextWrapping="Wrap"/></CheckBox>
    <CheckBox x:Name="FromGrant" Margin="0,8,0,0" Visibility="Collapsed">
      <TextBlock TextWrapping="Wrap" Text="Take it out of the blueprint's own grant instead of what the blueprint passes on. A grant needs the Cloud Application Administrator or Application Administrator role; what a blueprint passes on needs Agent ID Administrator."/>
    </CheckBox>
    <TextBlock x:Name="Notes" Foreground="#6B7280" FontSize="12" Margin="0,10,0,0" TextWrapping="Wrap"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,18,0,0">
      <Button x:Name="BtnCancel" Content="Cancel" Style="{DynamicResource Btn}" IsCancel="True" IsDefault="True" MinWidth="100" Margin="0,0,10,0"/>
      <Button x:Name="BtnOk" Style="{DynamicResource BtnDanger}" MinWidth="150"/>
    </StackPanel>
  </StackPanel>
</Window>
'@

# Build the one confirmation before an MCP permission change: per agent and server, the lever that will be used and what happens to
# the grant or the blueprint's inheritance. When a blueprint is shared, a check box names the other agents and plans again with
# their blueprint; another plans with the blueprint's grant in place of its inheritance.
function New-McpPlanDialog {
    param([object]$Context, [object[]]$RemoveRows, [object[]]$GrantRows, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($McpPlanXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:mcpPlanDialog = @{ Window = $d; Context = $Context; Remove = @($RemoveRows); Grant = @($GrantRows); Plan = @() }
    $script:mcpPlanDialog.Refresh = {
        $s = $script:mcpPlanDialog; $win = $s.Window
        $s.Plan = @(New-McpPermissionPlan -Context $s.Context -RemoveRows $s.Remove -GrantRows $s.Grant -IncludeSharedBlueprint:([bool]$win.FindName('Shared').IsChecked) `
                        -FromBlueprintGrant:([bool]$win.FindName('FromGrant').IsChecked))
        $win.FindName('Plan').ItemsSource = $s.Plan
        $n = @($s.Plan | Where-Object { $_.Change -ne 'None' }).Count
        $win.FindName('Message').Text = "$n change(s) for $(@($s.Plan | ForEach-Object { $_.AgentId } | Get-Distinct).Count) agent(s). Each uses the narrowest lever that reaches the agent; rows marked None change nothing, and say why."
        $win.FindName('Notes').Text = (@(Get-McpPlanNotes $s.Plan) + 'Undo last run puts every change back.') -join "`n"
        $ok = $win.FindName('BtnOk'); $ok.Content = "Apply $n change(s)"; $ok.IsEnabled = $n -gt 0
    }
    & $script:mcpPlanDialog.Refresh
    $with = @($script:mcpPlanDialog.Plan | Where-Object { $_.Shared } | ForEach-Object { $_.Others } | Get-Distinct)
    if ($with.Count) {
        $d.FindName('Shared').Visibility = 'Visible'
        $d.FindName('SharedText').Text = "Remove it from the shared blueprint's grant instead of blocking with Conditional Access. This also takes it away from: $($with -join ', ')."
        $d.FindName('Shared').Add_Click({ & $script:mcpPlanDialog.Refresh })
    }
    if (@($script:mcpPlanDialog.Plan | Where-Object { $_.Change -eq 'Remove' -and $_.Via -eq 'inheritance' }).Count -or $with.Count) {
        $d.FindName('FromGrant').Visibility = 'Visible'
        $d.FindName('FromGrant').Add_Click({ & $script:mcpPlanDialog.Refresh })
    }
    $d.FindName('BtnOk').Add_Click({ $script:mcpPlanDialog.Window.DialogResult = $true })
    $d
}

# Ask to confirm a plan. Returns { Plan = the changes to make }, or $null when cancelled.
function Read-McpPlanChoice {
    param([object]$Context, [object[]]$RemoveRows, [object[]]$GrantRows, [System.Windows.Window]$Owner)
    $d = New-McpPlanDialog -Context $Context -RemoveRows $RemoveRows -GrantRows $GrantRows -Owner $Owner
    if (-not $d.ShowDialog()) { return $null }
    [pscustomobject]@{ Plan = @($script:mcpPlanDialog.Plan | Where-Object { $_.Change -ne 'None' }) }
}

# Remove permission (the selected rows) or Set servers (the agent of the highlighted row). Plans each change with the narrowest
# lever, confirms once, asks for the write permission only then, applies and logs the changes, and reads the page again.
function Invoke-McpWindowPermission {
    param([System.Windows.Window]$Window, [ValidateSet('Remove', 'Set')][string]$Mode)
    $grid = $Window.FindName('McGrid'); $note = $Window.FindName('McNote')
    $report = $Window.Tag
    if (-not $report) { return }
    $pump = { $Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }
    $remove = @(); $add = @()
    if ($Mode -eq 'Remove') {
        $remove = @($grid.SelectedItems | Where-Object { $_.Kind -eq 'Agent' -and $_.Granted })
        if ($remove.Count -eq 0) { [void][Windows.MessageBox]::Show('None of the selected rows is a catalog agent that holds an Entra permission for the server.', 'MCP access', 'OK', 'Information'); return }
    } else {
        $row = $grid.SelectedItem
        if (-not $row -or $row.Kind -ne 'Agent' -or -not $row.AgentId) { return }
        $mine = @($report.Rows | Where-Object { $_.AgentId -eq $row.AgentId -and $_.ServerKey -ne 'agenttools' })
        $keys = @(@($report.ServerApps.Keys | Where-Object { $_ -ne 'agenttools' }) + @($mine | Where-Object { $_.Granted } | ForEach-Object { $_.ServerKey }) | Get-Distinct)
        $entries = @(foreach ($k in $keys) {
            $r = @($mine | Where-Object { $_.ServerKey -eq $k })[0]
            $app = $report.ServerApps[$k]
            [pscustomobject]@{ Key = $k; Server = $(if ($r) { $r.Server } else { $app.Name }); Held = [bool]($r -and $r.Granted); Grantable = [bool]$app
                               Permission = $(if ($r) { $r.Permission } else { 'None found' }); Declared = [bool]($r -and $r.Declared); Calls = $(if ($r) { $r.Calls30 } else { 0 }) }
        })
        $pick = Read-McpServerChoice -Agent $row.Agent -Entries @($entries | Sort-Object Server) -Owner $script:w
        if (-not $pick) { return }
        $remove = @($mine | Where-Object { $_.Granted -and $pick.Servers -notcontains $_.ServerKey })
        $want = @($entries | Where-Object { -not $_.Held -and $pick.Servers -contains $_.Key } | ForEach-Object { $_.Key })
        if ($want.Count) { $add = @(Resolve-McpBlockRows -Report $report -Packages @($script:mcpState.Packages | Where-Object { $_.id -eq $row.AgentId }) -Servers $want) }
        if ($remove.Count + $add.Count -eq 0) { $note.Text = "No change for $($row.Agent)."; return }
    }
    try {
        $Window.Cursor = [Windows.Input.Cursors]::Wait; $note.Text = 'Working out how to make each change...'; & $pump
        $context = Get-McpPermissionContext -Report $report -Catalog $script:mcpState.Packages -AgentIds @(@($remove) + @($add) | ForEach-Object { $_.AgentId } | Get-Distinct)
    } catch { $note.Text = 'Could not read what the change needs: ' + $_.Exception.Message; return }
    finally { $Window.Cursor = $null }
    $choice = Read-McpPlanChoice -Context $context -RemoveRows $remove -GrantRows $add -Owner $script:w
    if (-not $choice) { $note.Text = 'Cancelled.'; return }
    $plan = @($choice.Plan)
    try {
        foreach ($s in @(Get-McpPlanScopes $plan)) {
            if (-not (Test-GraphScope $s)) { $note.Text = "Granting $s`: finish the sign-in window..."; & $pump; Request-GraphScope $s }
        }
    } catch { $note.Text = 'Sign-in failed: ' + $_.Exception.Message; return }
    if ($script:ctx) { & $script:ctx.NewLogPath 'mcp-permission' }
    $note.Text = 'Changing MCP permissions...'; & $pump
    $recs = @(Invoke-McpPermissionChange -Changes $plan -PassThru)
    $done = @($recs | Where-Object { $_.Result -eq 'Done' })
    if ($done.Count -and $script:ctx) { $script:ctx.LastRun = $done; & $script:ctx.Summary }
    $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
    Update-McpAccessWindow -Window $Window -Load
    $note.Text = ("{0} changed, {1} skipped, {2} failed.{3}" -f $done.Count, @($recs | Where-Object { $_.Result -eq 'Skipped' }).Count, $failed.Count, $(if ($script:OutFile) { " Log: $script:OutFile" } else { '' }))
    if ($failed.Count) {
        $why = (@($failed | Select-Object -First 5 | ForEach-Object { "$($_.Agent) -> $($_.Server): $($_.Error)" }) -join "`n")
        [void][Windows.MessageBox]::Show("$($failed.Count) change(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
    }
}

function New-McpAccessWindow {
    param([System.Windows.Window]$Owner, [object[]]$Packages, [string[]]$OnlyIds, [int]$Days = 30)
    $d = [Windows.Markup.XamlReader]::Parse($McpAccessXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:mcWindow = $d
    $script:mcpState = @{ Packages = @($Packages); OnlyIds = @($OnlyIds | Where-Object { $_ }) }
    $box = $d.FindName('McDaysBox')
    for ($i = 0; $i -lt $box.Items.Count; $i++) { if ([int]$box.Items[$i].Tag -eq $Days) { $box.SelectedIndex = $i } }
    $d.FindName('BtnMcLoad').Add_Click({ Update-McpAccessWindow -Window $script:mcWindow -Load })
    $d.FindName('McDaysBox').Add_SelectionChanged({ Update-McpAccessWindow -Window $script:mcWindow })
    $d.FindName('McShowBox').Add_SelectionChanged({ Update-McpAccessWindow -Window $script:mcWindow })
    Register-TypingPause $d.FindName('McSearch') { Update-McpAccessWindow -Window $script:mcWindow }
    $d.FindName('McGrid').Add_SelectionChanged({
        $item = $script:mcWindow.FindName('McGrid').SelectedItem
        $script:mcWindow.FindName('McDetailGrid').ItemsSource = @(if ($item) { Get-McpAccessDetailRows $item })
        Update-McpButtons -Window $script:mcWindow
    })
    $d.FindName('BtnMcBlock').Add_Click({ Invoke-McpWindowBlock -Window $script:mcWindow -Mode On })
    $d.FindName('BtnMcReport').Add_Click({ Invoke-McpWindowBlock -Window $script:mcWindow -Mode Report-only })
    $d.FindName('BtnMcUnblock').Add_Click({ Invoke-McpWindowBlock -Window $script:mcWindow -Mode Remove })
    $d.FindName('BtnMcRemovePerm').Add_Click({ Invoke-McpWindowPermission -Window $script:mcWindow -Mode Remove })
    $d.FindName('BtnMcSetServers').Add_Click({ Invoke-McpWindowPermission -Window $script:mcWindow -Mode Set })
    $d.FindName('BtnMcExport').Add_Click({
        $shown = @($script:mcWindow.FindName('McGrid').ItemsSource)
        if ($shown.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'mcp-access.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($shown | Select-Object Agent, AgentId, Kind, Platform, Server, @{ n = 'EntraApplication'; e = { $_.ResourceAppId } }, Permission, @{ n = 'PermissionDetail'; e = { $_.PermParts -join ' | ' } },
            @{ n = 'SetUp'; e = { $_.Declared } }, Calls, Calls7, Calls14, Calls30, Connects, Errors, LastCall, Tools, Via, Block, BlockText, BlockPolicies, @{ n = 'CannotBlockBecause'; e = { $_.CanBlock } }, Note)
        Export-Rows -Rows $out -Path $dlg.FileName
    })
    $d.Add_ContentRendered({ if (-not $script:mcWindow.Tag) { Update-McpAccessWindow -Window $script:mcWindow -Load } })
    $d
}

function New-DetailWindow {
    param([object]$Row, [System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($DetailXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $d.FindName('Title').Text = $Row.Name
    $d.FindName('Subtitle').Text = 'Loading the full record...'
    $script:detailState = @{ Window = $d; Row = $Row; Detail = $null }
    $d.FindName('BtnExport').Add_Click({
        if (-not $script:detailState.Detail) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'JSON (*.json)|*.json'; $dlg.FileName = ('{0}.json' -f ($script:detailState.Detail.Name -replace '[^\w\-. ]', '_'))
        if ($dlg.ShowDialog()) { $script:detailState.Detail | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $dlg.FileName -Encoding utf8 }
    })
    $d.Tag = @{ Conv = ''; Mine = @(); MineAt = $null }
    $d.FindName('AiGrid').Add_SelectionChanged({ Update-AiDetailPane -Window $script:detailState.Window })
    $d.FindName('BtnAiConv').Add_Click({
        $win = $script:detailState.Window
        if ($win.Tag.Conv) { $win.Tag.Conv = '' }
        else { $sel = $win.FindName('AiGrid').SelectedItem; if ($sel -and $sel.Conversation) { $win.Tag.Conv = $sel.Conversation } }
        Update-AiActivityTab -Window $win -Row $script:detailState.Row
    })
    $d.FindName('BtnAiLoad').Add_Click({ Update-AiActivityTab -Window $script:detailState.Window -Row $script:detailState.Row -Load })
    $d.FindName('AiRiskyOnly').Add_Click({ Update-AiActivityTab -Window $script:detailState.Window -Row $script:detailState.Row })
    $d.Add_ContentRendered({
        if ($script:detailState.Detail) { return }
        try { Update-AiActivityTab -Window $script:detailState.Window -Row $script:detailState.Row } catch { $script:detailState.Window.FindName('AiNote').Text = 'AI activity: ' + $_.Exception.Message }
        $w = $script:detailState.Window
        try {
            $w.Cursor = [Windows.Input.Cursors]::Wait
            $script:detailState.Detail = Get-AgentDetail -Package $script:detailState.Row.Package
            Set-DetailWindowContent -Window $w -Detail $script:detailState.Detail
        } catch {
            $w.FindName('Subtitle').Text = 'Could not read the record: ' + $_.Exception.Message
        } finally { $w.Cursor = $null }
    })
    $d
}

# The first few failed records of a write action, one line each, for the message box.
function Get-FailureSummary {
    param([object[]]$Records)
    (@($Records | Where-Object { $_.Result -eq 'Failed' } | Select-Object -First 5 | ForEach-Object { "$($_.DisplayName): $($_.Error)" }) -join "`n")
}

# ---------------------------------------------------------------------------------------------
# Column filters on the console grid. Every column header has a small funnel that opens a box with a text search and the values the
# column holds, with counts. Text and ticked values narrow the grid together, and the filters of different columns add up. A filter
# lives only while its column is on screen.
# ---------------------------------------------------------------------------------------------

# One column's filter: text its cell must contain and/or the exact values it may have. An empty filter allows everything.
function New-ColumnFilter {
    [pscustomobject]@{ Text = ''; Values = (New-Object 'System.Collections.Generic.HashSet[string]') }
}

function Test-ColumnFilterActive {
    param($Filter)
    [bool]($Filter -and ($Filter.Text -or $Filter.Values.Count))
}

# The text a cell shows, for filtering. An empty cell reads as '(blank)' so it can be picked too.
function Get-CellText {
    param($Row, [string]$Prop)
    $v = $Row.$Prop
    $s = if ($null -eq $v) { '' } else { [string]$v }
    if ($s.Trim()) { $s } else { '(blank)' }
}

function Test-ColumnFilterMatch {
    param([string]$Cell, $Filter)
    if ($Filter.Values.Count -and -not $Filter.Values.Contains($Cell)) { return $false }
    if ($Filter.Text -and $Cell.IndexOf($Filter.Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
    $true
}

# The values a column holds across the rows, most common first, with counts, for the list in the filter box. Text narrows the list.
function Get-ColumnChoices {
    param([object[]]$Rows, [string]$Prop, [string]$Text, [int]$Max = 200)
    $groups = @($Rows | Group-Object { Get-CellText $_ $Prop } |
        Where-Object { -not $Text -or $_.Name.IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -ge 0 } |
        Sort-Object @{ e = { -$_.Count } }, Name)
    [pscustomobject]@{ Total = $groups.Count; Items = @($groups | Select-Object -First $Max | ForEach-Object { [pscustomobject]@{ Value = $_.Name; Count = $_.Count } }) }
}

# Refill the value list of the open filter box from the rows and the text typed.
function Update-ColumnFilterList {
    $st = $script:colPop
    if (-not $st) { return }
    $choices = Get-ColumnChoices -Rows @($script:ctx.Rows) -Prop $st.Prop -Text $st.Filter.Text
    $st.List.Children.Clear()
    foreach ($c in $choices.Items) {
        $cb = New-Object Windows.Controls.CheckBox
        $cb.Content = ('{0}  ({1})' -f $c.Value, $c.Count); $cb.Tag = $c.Value; $cb.Margin = New-Object Windows.Thickness(0, 3, 0, 3)
        $cb.IsChecked = $st.Filter.Values.Contains($c.Value)
        $cb.Add_Checked({ param($s, $e) [void]$script:colPop.Filter.Values.Add([string]$s.Tag); & $script:ctx.ColChanged })
        $cb.Add_Unchecked({ param($s, $e) [void]$script:colPop.Filter.Values.Remove([string]$s.Tag); & $script:ctx.ColChanged })
        [void]$st.List.Children.Add($cb)
    }
    $st.Note.Text = if ($choices.Total -eq 0) { 'No value contains that text.' }
                    elseif ($choices.Total -gt @($choices.Items).Count) { 'Showing the {0} most common of {1} values. Type to narrow the list.' -f @($choices.Items).Count, $choices.Total }
                    else { '{0} value(s). Tick some to show only those; the text box matches part of a value.' -f $choices.Total }
}

# Open the filter box under a column's funnel.
function Show-ColumnFilter {
    param([string]$Header, [System.Windows.FrameworkElement]$Anchor)
    if ($script:colPop) { $script:colPop.Popup.IsOpen = $false }
    $f = $script:ctx.ColFilters[$Header]
    $pop = New-Object Windows.Controls.Primitives.Popup
    $pop.PlacementTarget = $Anchor; $pop.Placement = [Windows.Controls.Primitives.PlacementMode]::Bottom; $pop.StaysOpen = $false; $pop.AllowsTransparency = $true

    $stack = New-Object Windows.Controls.StackPanel
    $title = New-Object Windows.Controls.TextBlock; $title.Text = "Filter: $Header"; $title.FontWeight = [Windows.FontWeights]::SemiBold; $title.Margin = New-Object Windows.Thickness(0, 0, 0, 8)
    $text = New-Object Windows.Controls.TextBox; $text.Text = $f.Text; $text.ToolTip = 'Show rows whose value contains this text.'
    $list = New-Object Windows.Controls.StackPanel
    $scroll = New-Object Windows.Controls.ScrollViewer; $scroll.MaxHeight = 240; $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.Content = $list; $scroll.Margin = New-Object Windows.Thickness(0, 8, 0, 0)
    $note = New-Object Windows.Controls.TextBlock; $note.TextWrapping = 'Wrap'; $note.Foreground = [Windows.Media.Brushes]::Gray; $note.FontSize = 11.5; $note.Margin = New-Object Windows.Thickness(0, 8, 0, 0)
    $clear = New-Object Windows.Controls.Button; $clear.Content = 'Clear this filter'; $clear.Style = $script:w.FindResource('BtnLink'); $clear.HorizontalAlignment = 'Left'; $clear.Margin = New-Object Windows.Thickness(0, 6, 0, 0)
    foreach ($el in $title, $text, $scroll, $note, $clear) { [void]$stack.Children.Add($el) }

    $box = New-Object Windows.Controls.Border
    $box.Background = [Windows.Media.Brushes]::White; $box.BorderBrush = (New-Object Windows.Media.BrushConverter).ConvertFromString('#D1D5DB'); $box.BorderThickness = New-Object Windows.Thickness(1)
    $box.CornerRadius = New-Object Windows.CornerRadius(8); $box.Padding = New-Object Windows.Thickness(12); $box.Width = 300; $box.Child = $stack
    $pop.Child = $box

    $script:colPop = @{ Popup = $pop; Prop = $script:ctx.ColProp[$Header]; Filter = $f; List = $list; Note = $note; Text = $text }
    $text.Add_TextChanged({ param($s, $e) $script:colPop.Filter.Text = $s.Text.Trim(); Update-ColumnFilterList; & $script:ctx.ColChanged })
    $clear.Add_Click({ param($s, $e) $st = $script:colPop; $st.Filter.Text = ''; $st.Filter.Values.Clear(); $st.Text.Text = ''; Update-ColumnFilterList; & $script:ctx.ColChanged })
    Update-ColumnFilterList
    $pop.IsOpen = $true
    [void]$text.Focus()
}

# ---------------------------------------------------------------------------------------------
# Built-in hunting queries for the Hunting page: a curated set from the Agent365-Hunting library, validated against Defender
# Advanced Hunting. Each one reads the last 30 days unless its first lines say otherwise; the page lets you edit one before it runs.
# ---------------------------------------------------------------------------------------------
$script:HuntingQueries = @(
    [pscustomobject]@{ Category = 'Inventory'; Name = 'Agents missing governance attributes'
                       Description = 'Agents missing governance attributes: Entra agent ID, blueprint, owner, creator (sponsor proxy), or observability ID'
                       Query = @'
// Advanced Hunting exposes no sponsor field; the registry creator is the closest accountable person
let window = 30d;
AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo
| extend MissingEntraAgentId = isempty(EntraAgentID),
         MissingBlueprint = isempty(EntraBlueprintID),
         MissingOwner = isempty(Owners) or tostring(Owners) == "[]",
         MissingCreator = isempty(tostring(r.creatorId)) and isempty(tostring(r.createdBy)),
         MissingObservability = isempty(ObservabilityID)
// Platforms where an Entra agent identity is part of the registration; catalog and local agents run under the user's identity
| extend IdentityExpected = Platform in ("Copilot Studio", "Microsoft Foundry"), TenantBuilt = tostring(r.scope) == "tenant"
| extend Gaps = pack_array(
    iff(MissingEntraAgentId, "Entra agent ID", ""),
    iff(MissingBlueprint, "Blueprint", ""),
    iff(MissingOwner, "Owner", ""),
    iff(MissingCreator, "Creator", ""),
    iff(MissingObservability, "Observability ID", ""))
| mv-apply Gap = Gaps on (where isnotempty(Gap) | summarize Gaps = make_list(Gap))
| extend GapCount = array_length(Gaps),
         NoAccountablePerson = MissingOwner and MissingCreator,
         Severity = case(
            IdentityExpected and (MissingEntraAgentId or MissingObservability), "High",
            MissingOwner and MissingCreator and (IdentityExpected or TenantBuilt), "High",
            MissingOwner and MissingCreator, "Low",
            MissingOwner or MissingCreator or MissingObservability, "Medium",
            "Low")
| where GapCount > 0
| project Severity, GapCount, Gaps, Agent = Name, Platform, PublishedStatus, LifecycleStatus, IdentityExpected, TenantBuilt, NoAccountablePerson,
          MissingEntraAgentId, MissingBlueprint, MissingOwner, MissingCreator, MissingObservability,
          Publisher = tostring(r.developerName), AppType = tostring(r.appType), Scope = tostring(r.scope),
          Owners, CreatorId = tostring(r.creatorId), EntraAgentID, EntraBlueprintID, ObservabilityID,
          Created = coalesce(todatetime(CreatedDateTime), todatetime(r.createdDate)), LastUpdated = coalesce(todatetime(LastUpdatedDateTime), todatetime(r.lastUpdatedDate)),
          AgentId
| order by Severity asc, GapCount desc, Platform asc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Inventory'; Name = 'Orphaned agents'
                       Description = 'Agents whose accountable people are gone: owners and creator that are disabled, deleted, or not found in the directory, with the usage and permissions the agent still has'
                       Query = @'
// An owner that is a group or a service principal is not in IdentityInfo and also reports as not found
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let identities = IdentityInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AccountObjectId
| project PersonId = AccountObjectId, PersonUpn = AccountUpn, PersonName = AccountDisplayName, PersonDepartment = Department, PersonEnabled = IsAccountEnabled,
          PersonManager = tostring(column_ifexists("Manager", ""));
// Owners and the creator are the accountable people; Advanced Hunting exposes no sponsor field
let people = agents
| extend OwnerIds = iff(isempty(Owners) or tostring(Owners) == "[]", dynamic([]), Owners), CreatorId = tostring(r.creatorId)
| extend Entries = array_concat(OwnerIds, iff(isnotempty(CreatorId), pack_array(CreatorId), dynamic([])))
| mv-expand PersonId = Entries to typeof(string)
| where isnotempty(PersonId)
| extend Role = case(set_has_element(OwnerIds, PersonId) and PersonId == CreatorId, "Owner and creator", set_has_element(OwnerIds, PersonId), "Owner", "Creator")
| distinct AgentId, PersonId, Role
| join kind=leftouter identities on PersonId
| extend PersonState = case(isempty(PersonUpn) and isempty(PersonName), "Not found in directory", PersonEnabled == false, "Disabled", "Active")
| summarize People = make_list(strcat(Role, ": ", coalesce(PersonUpn, PersonName, PersonId), " [", PersonState, "]"), 15),
            ActivePeople = countif(PersonState == "Active"), DisabledPeople = countif(PersonState == "Disabled"), MissingPeople = countif(PersonState == "Not found in directory"),
            ActiveOwners = countif(PersonState == "Active" and Role startswith "Owner"), TotalOwners = countif(Role startswith "Owner"),
            Escalation = make_set_if(PersonManager, isnotempty(PersonManager) and PersonState != "Active", 5), Departments = make_set_if(PersonDepartment, isnotempty(PersonDepartment), 5)
    by AgentId;
let usage = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction", "ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId))
| extend Keys = pack_array(K, P)
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key) and isnotempty(EventId)
| join kind=inner agentKeys on Key
| summarize arg_max(Timestamp, AccountObjectId, ActionType) by AgentId, EventId
| summarize Events30d = count(), Users30d = dcountif(AccountObjectId, isnotempty(AccountObjectId)), LastActivity = max(Timestamp) by AgentId;
let privileges = OAuthAppInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by OAuthAppId
| join kind=inner (
    agents
    | extend AppIds = pack_array(tostring(EntraAgentID), tostring(EntraBlueprintID))
    | mv-expand AppId = AppIds to typeof(string)
    | where isnotempty(AppId)
    | distinct AgentId, AppId
  ) on $left.OAuthAppId == $right.AppId
| summarize AppPrivilegeLevels = make_set(PrivilegeLevel) by AgentId;
agents
| join kind=leftouter people on AgentId
| join kind=leftouter usage on AgentId
| join kind=leftouter privileges on AgentId
| extend ActivePeople = coalesce(ActivePeople, 0), DisabledPeople = coalesce(DisabledPeople, 0), MissingPeople = coalesce(MissingPeople, 0),
         ActiveOwners = coalesce(ActiveOwners, 0), TotalOwners = coalesce(TotalOwners, 0), Events30d = coalesce(Events30d, 0)
| extend Finding = case(DisabledPeople + MissingPeople > 0 and ActivePeople == 0, "All accountable people disabled or gone",
                        TotalOwners > 0 and ActiveOwners == 0, "No active owner, creator still active",
                        DisabledPeople + MissingPeople > 0, "Some accountable people disabled or gone",
                        "")
| where isnotempty(Finding)
| extend Severity = case(Finding startswith "All" and (Events30d > 0 or tostring(AppPrivilegeLevels) has "High"), "High",
                         Finding startswith "All" or Finding startswith "No active", "Medium",
                         "Low")
| project Severity, Finding, Agent = Name, Platform, PublishedStatus, LifecycleStatus, People, ActivePeople, DisabledPeople, MissingPeople, Escalation, Departments,
          Events30d, Users30d = coalesce(Users30d, 0), LastActivity, AppPrivilegeLevels, CreatedDateTime, LastUpdatedDateTime, AgentId, EntraAgentID
| order by case(Severity == "High", 1, Severity == "Medium", 2, 3) asc, Events30d desc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Inventory'; Name = 'Unregistered AI runtimes on endpoints'
                       Description = 'AI runtimes running on endpoints that are not in the Agent 365 registry: process, users, connections to model providers, protection events, and host posture (Device-prefixed columns describe the host, not the runtime)'
                       Query = @'
let window = 30d;
let knownRuntimes = dynamic(["ollama.exe", "ollama", "ollama app.exe", "lm studio.exe", "lmstudio.exe", "gpt4all.exe", "jan.exe", "llama-server.exe", "llamafile.exe", "koboldcpp.exe",
                             "claude.exe", "cowork-svc.exe", "codex.exe", "cursor.exe", "copilot.exe", "github-copilot-cli.exe", "anythingllm.exe", "msty.exe", "open-webui.exe", "aider.exe", "continue.exe", "windsurf.exe", "gemini.exe"]);
let commandMarkers = dynamic(["ollama serve", "ollama run", "lmstudio", "llama.cpp", "llama-server", "langchain", "autogen", "crewai", "semantic-kernel", "semantic_kernel", "openai-agents", "agents-sdk", "copilot-cli", "claude-code", "codex-cli", "mcp-server", "modelcontextprotocol", "vllm", "text-generation-webui", "localai"]);
let providerHosts = dynamic(["api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai", "api.cohere.ai", "openrouter.ai", "api.groq.com", "huggingface.co", "api.deepseek.com", "api.together.xyz", "api.perplexity.ai", "api.x.ai", "openai.azure.com", "cognitiveservices.azure.com", "services.ai.azure.com"]);
// Registered local agents: device and process pairs already discovered
let registered = AgentsInfo
| where Timestamp > ago(window) and Platform == "LocalAgents"
| summarize arg_max(Timestamp, *) by AgentId
| extend m = RawAgentInfo.localAgentMetadata
| project DeviceId = tostring(m.machineId), Process = tolower(tostring(m.relatedProcess)), RegisteredAgent = Name, RegisteredStatus = iff(isempty(LifecycleStatus), "Current", LifecycleStatus)
| summarize RegisteredAgents = make_set(strcat(RegisteredAgent, " (", RegisteredStatus, ")")) by DeviceId, Process
// Companion processes of a registered runtime count as registered on the same device
| join kind=leftouter (datatable(Process:string, Companion:string)["claude.exe", "cowork-svc.exe"]) on Process
| extend Process = pack_array(Process, Companion)
| mv-expand Process to typeof(string)
| where isnotempty(Process)
| project DeviceId, Process, RegisteredAgents;
// Runtime processes seen on endpoints
let runtimeProcs = DeviceProcessEvents
| where Timestamp > ago(window)
| where FileName in~ (knownRuntimes) or ProcessCommandLine has_any (commandMarkers)
| extend Process = tolower(FileName)
| summarize Executions = count(), ProcessFirstSeen = min(Timestamp), ProcessLastSeen = max(Timestamp),
            Users = make_set(strcat(AccountDomain, "\\", AccountName)), ProductNames = make_set_if(ProcessVersionInfoProductName, isnotempty(ProcessVersionInfoProductName)),
            ProductVersions = make_set_if(ProcessVersionInfoProductVersion, isnotempty(ProcessVersionInfoProductVersion)), Publishers = make_set_if(ProcessVersionInfoCompanyName, isnotempty(ProcessVersionInfoCompanyName)),
            ParentProcesses = make_set(InitiatingProcessFileName), Hashes = make_set(SHA256, 5), FolderPaths = make_set(FolderPath, 5), CommandLineSamples = make_set(substring(ProcessCommandLine, 0, 160), 5)
    by DeviceId, DeviceName, Process;
// Processes talking to model provider endpoints, whether or not they are known runtimes
let providerTalkers = DeviceNetworkEvents
| where Timestamp > ago(window)
| where RemoteUrl has_any (providerHosts)
| extend Process = tolower(InitiatingProcessFileName)
| summarize ProviderConnections = count(), ProviderHosts = make_set(tostring(parse_url(strcat("https://", RemoteUrl)).Host)), ProviderFirstSeen = min(Timestamp), ProviderLastSeen = max(Timestamp),
            ProviderUsers = make_set(strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName))
    by DeviceId, DeviceName, Process;
let candidates = runtimeProcs
| join kind=fullouter providerTalkers on DeviceId, Process
| extend DeviceId = coalesce(DeviceId, DeviceId1), DeviceName = coalesce(DeviceName, DeviceName1), Process = coalesce(Process, Process1)
| project-away DeviceId1, DeviceName1, Process1;
// All connections and listening ports of the candidate processes
let net = DeviceNetworkEvents
| where Timestamp > ago(window)
| extend Process = tolower(InitiatingProcessFileName)
| join kind=inner (candidates | distinct DeviceId, Process) on DeviceId, Process
| summarize Connections = countif(ActionType != "ListeningConnectionCreated"), RemoteHosts = make_set_if(coalesce(RemoteUrl, RemoteIP), ActionType != "ListeningConnectionCreated" and isnotempty(coalesce(RemoteUrl, RemoteIP)), 20),
            RemotePorts = make_set_if(RemotePort, ActionType != "ListeningConnectionCreated", 10), ListeningPorts = make_set_if(LocalPort, ActionType == "ListeningConnectionCreated")
    by DeviceId, Process;
// Defender for Endpoint protection events involving the candidate processes
let protection = DeviceEvents
| where Timestamp > ago(window)
| extend Process = tolower(InitiatingProcessFileName)
| join kind=inner (candidates | distinct DeviceId, Process) on DeviceId, Process
| summarize ProtectionEvents = count(), ProtectionEventTypes = make_set(ActionType), AvDetections = countif(ActionType == "AntivirusDetection"),
            ExploitGuardBlocks = countif(ActionType startswith "ExploitGuard"), AsrEvents = countif(ActionType startswith "AsrRule"), LastProtectionEvent = max(Timestamp)
    by DeviceId, Process;
let deviceInfo = DeviceInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by DeviceId
| project DeviceId, DeviceOSPlatform = OSPlatform, DeviceOSVersion = OSVersionInfo, DeviceExposureLevel = ExposureLevel, DeviceAssetValue = column_ifexists("AssetValue", ""), DeviceMachineGroup = MachineGroup, DeviceJoinType = JoinType, DeviceOnboardingStatus = OnboardingStatus;
candidates
| join kind=leftouter registered on DeviceId, Process
| join kind=leftouter net on DeviceId, Process
| join kind=leftouter protection on DeviceId, Process
| join kind=leftouter deviceInfo on DeviceId
| extend Status = iff(array_length(RegisteredAgents) > 0, "Registered", "Unregistered"),
         Signal = case(Executions > 0 and ProviderConnections > 0, "Known runtime with provider traffic", Executions > 0, "Known runtime", "Provider traffic only")
| project Status, Signal, DeviceName, Process, RegisteredAgents,
          Executions = coalesce(Executions, 0), ProcessFirstSeen, ProcessLastSeen, Users, ProductNames, ProductVersions, Publishers, ParentProcesses, FolderPaths, CommandLineSamples, Hashes,
          ProviderConnections = coalesce(ProviderConnections, 0), ProviderHosts, ProviderUsers, ProviderFirstSeen, ProviderLastSeen,
          Connections = coalesce(Connections, 0), RemoteHosts, RemotePorts, ListeningPorts,
          ProtectionEvents = coalesce(ProtectionEvents, 0), ProtectionEventTypes, AvDetections = coalesce(AvDetections, 0), ExploitGuardBlocks = coalesce(ExploitGuardBlocks, 0), AsrEvents = coalesce(AsrEvents, 0), LastProtectionEvent,
          DeviceOSPlatform, DeviceOSVersion, DeviceExposureLevel, DeviceAssetValue, DeviceMachineGroup, DeviceJoinType, DeviceOnboardingStatus, DeviceId
| order by Status desc, Signal asc, DeviceName asc, Executions desc
'@ },
    [pscustomobject]@{ Category = 'Telemetry'; Name = 'Telemetry health'
                       Description = 'Telemetry health in both directions: registered agents that emit no activity records, and agent ids that emit activity records but resolve to no registered agent'
                       Query = @'
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprints = agents
| where isnotempty(EntraBlueprintID)
| summarize BlueprintAgents = dcount(AgentId), BlueprintAgentNames = make_set(Name, 5) by Key = tostring(EntraBlueprintID);
let activity = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer", "InferenceCall", "CopilotInteraction", "ConnectedAIAppInteraction")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId)),
         LoggedName = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentName), tostring(RawEventData.AgentName))
| where isnotempty(EventId) and (isnotempty(K) or isnotempty(P) or isnotempty(B))
| project Timestamp, ActionType, EventId, K, P, B, LoggedName, Application, AccountObjectId;
let matched = union
    (activity | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (activity | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key)
| summarize arg_max(Timestamp, ActionType) by AgentId, EventId;
let emitting = matched
| summarize Events = count(), RecordTypes = make_set(ActionType), LastEvent = max(Timestamp) by AgentId;
// Direction 1: registered, expected to log, and silent
let silent = agents
| join kind=leftanti emitting on AgentId
| where Platform != "LocalAgents"
| extend HasObservabilityId = isnotempty(ObservabilityID), HasEntraAgentId = isnotempty(EntraAgentID)
| extend Finding = case(PublishedStatus =~ "Published" and HasObservabilityId, "Has observability id, no activity records (unused or not logging)",
                        PublishedStatus =~ "Published" and HasEntraAgentId, "Has Entra agent id, no activity records (unused or not logging)",
                        PublishedStatus =~ "Published", "Published without any identifier that activity records use",
                        "")
| where isnotempty(Finding)
| project Direction = "Registered but silent", Finding, Agent = Name, Platform, PublishedStatus, LifecycleStatus, Events = 0, RecordTypes = dynamic([]), Users = 0,
          FirstEvent = datetime(null), LastEvent = datetime(null), LoggedId = "", BlueprintId = tostring(EntraBlueprintID), BlueprintAgents = 0, BlueprintAgentNames = dynamic([]),
          Applications = dynamic([]), RegistryAgentId = AgentId, EntraAgentID = tostring(EntraAgentID), ObservabilityID = tostring(ObservabilityID), LastUpdated = todatetime(LastUpdatedDateTime);
// Direction 2: logging, and not resolvable to one registered agent
let unregistered = activity
| join kind=leftanti matched on EventId
| summarize Events = dcount(EventId), RecordTypes = make_set(ActionType), Users = dcountif(AccountObjectId, isnotempty(AccountObjectId)),
            FirstEvent = min(Timestamp), LastEvent = max(Timestamp), LoggedNames = make_set_if(LoggedName, isnotempty(LoggedName), 3), Applications = make_set_if(Application, isnotempty(Application), 3)
    by LoggedId = coalesce(K, P), BlueprintId = B
| join kind=leftouter blueprints on $left.BlueprintId == $right.Key
| extend BlueprintAgents = coalesce(BlueprintAgents, 0)
| extend Finding = case(BlueprintAgents == 1, "Id not registered, blueprint maps to one agent",
                        BlueprintAgents > 1, "Id not registered, blueprint shared by several agents",
                        isnotempty(BlueprintId), "Id and blueprint not registered",
                        "Id not registered, no blueprint on the record")
| project Direction = "Logging but not registered", Finding, Agent = tostring(LoggedNames[0]), Platform = "", PublishedStatus = "", LifecycleStatus = "", Events, RecordTypes, Users,
          FirstEvent, LastEvent, LoggedId, BlueprintId, BlueprintAgents, BlueprintAgentNames = coalesce(BlueprintAgentNames, dynamic([])),
          Applications, RegistryAgentId = "", EntraAgentID = "", ObservabilityID = "", LastUpdated = datetime(null);
union silent, unregistered
| order by Direction asc, Events desc, Finding asc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Telemetry'; Name = 'Agent access trend daily'
                       Description = 'Daily trend of agent access by users: interactions, distinct agents used, and distinct users per day over 30 days'
                       Query = @'
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(RawAgentInfo.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
// Blueprint fallback for records that carry only a blueprint id; used only when no direct key matches and the blueprint maps to a single agent
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let interactions = CloudAppEvents
| where Timestamp > ago(window)
| where ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction")
| where isnotempty(AccountObjectId)
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId))
| where isnotempty(EventId)
| project Timestamp, AccountObjectId, EventId, K, P, B;
let interactionsDirect = union
    (interactions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (interactions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
union
    interactionsDirect,
    (interactions | join kind=leftanti interactionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(Timestamp, AccountObjectId, AgentId) by EventId
| make-series Interactions = count(), ActiveAgents = dcount(AgentId), ActiveUsers = dcount(AccountObjectId)
    on Timestamp from startofday(ago(window)) to startofday(now()) step 1d
| mv-expand Day = Timestamp to typeof(datetime), Interactions to typeof(long), ActiveAgents to typeof(long), ActiveUsers to typeof(long)
| project Day, Interactions, ActiveAgents, ActiveUsers
| order by Day asc
'@ },
    [pscustomobject]@{ Category = 'Alerts'; Name = 'Agents at risk'
                       Description = 'Agents at risk: alerts with their source and entities, real-time protection outcomes, exposure indicators, risky-user access, and privilege context, one row per agent'
                       Query = @'
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let agentApps = agents
| extend AppIds = pack_array(tostring(EntraAgentID), tostring(EntraBlueprintID))
| mv-expand AppId = AppIds to typeof(string)
| where isnotempty(AppId)
| distinct AgentId, AppId;
// Azure AI resource behind Foundry agents, for model-level alerts that name the resource rather than the agent
let agentResources = agents
| where tostring(SourceAgentId) startswith "/subscriptions/"
| extend ResourceID = tolower(extract(@"(?i)^(/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.cognitiveservices/accounts/[^/]+)", 1, tostring(SourceAgentId)))
| where isnotempty(ResourceID)
| distinct AgentId, ResourceID;
// 1. Alerts attributed to the agent, through the agent entity or the Azure resource
let evidence = AlertEvidence | where Timestamp > ago(window);
let alertsByAgentEntity = evidence
| where EntityType == "AIAgent"
| extend K = tostring(parse_json(AdditionalFields).AgentId)
| join kind=inner agentKeys on $left.K == $right.Key
| distinct AgentId, AlertId
| extend Via = "Agent entity";
let alertsByResource = evidence
| where EntityType == "CloudResource" and isnotempty(ResourceID)
| extend ResourceID = tolower(ResourceID)
| join kind=inner agentResources on ResourceID
| distinct AgentId, AlertId
| extend Via = "Azure AI resource";
let agentAlerts = union alertsByAgentEntity, alertsByResource
| summarize Via = min(Via) by AgentId, AlertId;
let alertSummary = agentAlerts
| join kind=inner (AlertInfo | where Timestamp > ago(window)) on AlertId
| extend SeverityRank = case(Severity == "High", 3, Severity == "Medium", 2, Severity == "Low", 1, 0)
| summarize Alerts = dcount(AlertId), HighestAlertSeverityRank = max(SeverityRank),
            AlertTitles = make_set(strcat(Severity, ": ", Title)),
            AlertSources = make_set(strcat(ServiceSource, " / ", DetectionSource)),
            AlertCategories = make_set(Category),
            AttackTechniques = make_set_if(AttackTechniques, isnotempty(AttackTechniques) and AttackTechniques != "[]"),
            AttributedVia = make_set(Via),
            FirstAlert = min(Timestamp), LastAlert = max(Timestamp)
    by AgentId
| extend HighestAlertSeverity = case(HighestAlertSeverityRank == 3, "High", HighestAlertSeverityRank == 2, "Medium", HighestAlertSeverityRank == 1, "Low", "Informational");
let alertEntities = agentAlerts
| join kind=inner evidence on AlertId
| summarize AlertUsers = make_set_if(AccountUpn, isnotempty(AccountUpn)),
            AlertUrls = make_set_if(RemoteUrl, isnotempty(RemoteUrl)),
            AlertIPs = make_set_if(RemoteIP, isnotempty(RemoteIP)),
            AlertApps = make_set_if(coalesce(Application, OAuthApplicationId), isnotempty(coalesce(Application, OAuthApplicationId))),
            AlertFiles = make_set_if(FileName, isnotempty(FileName)),
            AlertResources = make_set_if(CloudResource, isnotempty(CloudResource))
    by AgentId;
// 2. Real-time protection audits and blocks
let rtp = BehaviorEntities
| where Timestamp > ago(window) and EntityType == "AIAgent" and ActionType startswith "BehaviorAgentRTP"
| extend K = tostring(parse_json(AdditionalFields).AgentId)
| join kind=inner agentKeys on $left.K == $right.Key
| join kind=inner (BehaviorInfo | where Timestamp > ago(window) | project BehaviorId, Categories, AccountUpn) on BehaviorId
| summarize RtpAudits = dcountif(BehaviorId, ActionType == "BehaviorAgentRTPAudit"), RtpBlocks = dcountif(BehaviorId, ActionType == "BehaviorAgentRTPBlock"),
            RtpCategories = make_set(tostring(Categories)), RtpUsers = make_set_if(AccountUpn, isnotempty(AccountUpn)), LastRtp = max(Timestamp)
    by AgentId;
// 3. Exposure graph indicators
let idMap = agents
| extend Keys = pack_array(AgentId, tostring(EntraAgentID))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let posture = ExposureGraphNodes
| where NodeLabel in ("ai-agent", "copilot-studio-ai-agent")
| extend p = NodeProperties.rawData
| extend Keys = pack_array(tostring(p.aiAgentMetadata.id), tostring(p.aiAgentMetadata.entraAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| join kind=inner idMap on Key
| summarize ActiveThreat = max(isnotnull(p.activeThreatIndicator)),
            BlastRadius = max(tostring(p.blastRadiusIndicator.blastRadiusLevel)),
            NoGuardrails = max(isnotnull(p.noGuardrailsIndicator)),
            WeakInstructions = max(isnotnull(p.weakInstructionsIndicator)),
            NoAuthentication = max(isnotnull(p.noAuthenticationIndicator)),
            PrivilegedBusinessAccess = max(isnotnull(p.privilegedBusinessSystemAccessIndicator)),
            PrivilegedDevAccess = max(isnotnull(p.privilegedSoftwareDevelopmentAccessIndicator)),
            HighAutonomy = max(isnotnull(p.agentWithHighAutonomyIndicator))
    by AgentId;
// 4. Access by risky users, and overall usage
let riskyUsers = IdentityInfo
| where Timestamp > ago(window) and Type == "User"
| summarize arg_max(Timestamp, *) by AccountObjectId
| where RiskLevel in~ ("Low", "Medium", "High") or RiskStatus in~ ("AtRisk", "ConfirmedCompromised")
| project AccountObjectId, AccountUpn, RiskLevel, RiskStatus;
let interactions = CloudAppEvents
| where Timestamp > ago(window)
| where ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId))
| where isnotempty(EventId)
| project Timestamp, AccountObjectId, EventId, K, P, B;
let interactionsDirect = union
    (interactions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (interactions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let usage = union
    interactionsDirect,
    (interactions | join kind=leftanti interactionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(Timestamp, AccountObjectId) by AgentId, EventId
| join kind=leftouter riskyUsers on AccountObjectId
| summarize Interactions30d = count(), Users30d = dcountif(AccountObjectId, isnotempty(AccountObjectId)), LastInteraction = max(Timestamp),
            RiskyUserCount = dcountif(AccountObjectId, isnotempty(RiskLevel)),
            RiskyUsers = make_set_if(strcat(AccountUpn, " (", RiskLevel, "/", RiskStatus, ")"), isnotempty(RiskLevel))
    by AgentId;
// 5. Privilege context
let privilege = OAuthAppInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by OAuthAppId
| join kind=inner agentApps on $left.OAuthAppId == $right.AppId
| summarize AppPrivilegeLevels = make_set(PrivilegeLevel), HighPrivilegeApp = max(PrivilegeLevel == "High"), AppRiskScore = max(RiskScore) by AgentId;
agents
| join kind=leftouter alertSummary on AgentId
| join kind=leftouter alertEntities on AgentId
| join kind=leftouter rtp on AgentId
| join kind=leftouter posture on AgentId
| join kind=leftouter usage on AgentId
| join kind=leftouter privilege on AgentId
| extend Alerts = coalesce(Alerts, 0), RtpAudits = coalesce(RtpAudits, 0), RtpBlocks = coalesce(RtpBlocks, 0), RiskyUserCount = coalesce(RiskyUserCount, 0),
         Interactions30d = coalesce(Interactions30d, 0), Users30d = coalesce(Users30d, 0)
| extend Reasons = pack_array(
    iff(Alerts > 0, strcat(Alerts, " alert(s), highest ", HighestAlertSeverity), ""),
    iff(RtpBlocks > 0, strcat(RtpBlocks, " interaction(s) blocked by real-time protection"), ""),
    iff(RtpAudits > 0, strcat(RtpAudits, " interaction(s) flagged in audit mode"), ""),
    iff(coalesce(ActiveThreat, false), "Active threat indicator in exposure graph", ""),
    iff(BlastRadius == "High", "High blast radius", ""),
    iff(coalesce(NoGuardrails, false), "No guardrails declared", ""),
    iff(coalesce(WeakInstructions, false), "Weak instructions", ""),
    iff(coalesce(NoAuthentication, false), "Tools reachable without authentication", ""),
    iff(RiskyUserCount > 0, strcat(RiskyUserCount, " risky user(s) interacted with the agent"), ""),
    iff(coalesce(HighPrivilegeApp, false), "App privilege level High", ""),
    iff(coalesce(PrivilegedBusinessAccess, false), "Privileged business system access", ""))
| mv-apply Reason = Reasons on (where isnotempty(Reason) | summarize Reasons = make_list(Reason))
| extend RiskScore = array_length(Reasons)
             + iff(HighestAlertSeverity == "High", 3, iff(HighestAlertSeverity == "Medium", 2, 0))
             + iff(RtpBlocks > 0, 2, 0)
             + iff(coalesce(ActiveThreat, false), 2, 0)
             + iff(RiskyUserCount > 0, 1, 0)
| extend Severity = case(
    HighestAlertSeverity == "High" or RtpBlocks > 0 or coalesce(ActiveThreat, false), "High",
    Alerts > 0 or RtpAudits > 0 or RiskyUserCount > 0 or BlastRadius == "High", "Medium",
    RiskScore > 0, "Low",
    "None")
| where Severity != "None"
| project Severity, RiskScore, Reasons, Agent = Name, Platform, PublishedStatus, LifecycleStatus, Publisher = tostring(r.developerName), Owners,
          Alerts, HighestAlertSeverity, AlertTitles, AlertSources, AlertCategories, AttackTechniques, AttributedVia, FirstAlert, LastAlert,
          AlertUsers, AlertUrls, AlertIPs, AlertApps, AlertFiles, AlertResources,
          RtpAudits, RtpBlocks, RtpCategories, RtpUsers, LastRtp,
          ActiveThreat, BlastRadius, NoGuardrails, WeakInstructions, NoAuthentication, PrivilegedBusinessAccess, PrivilegedDevAccess, HighAutonomy,
          RiskyUserCount, RiskyUsers, Interactions30d, Users30d, LastInteraction,
          AppRiskScore, AppPrivilegeLevels, HighPrivilegeApp, DeclaredTools, McpServers, Guardrails,
          AgentId, EntraAgentID, EntraBlueprintID, SourceAgentId
| order by Severity asc, RiskScore desc, Alerts desc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Alerts'; Name = 'Alerts by title'
                       Description = 'Alert volume per title and detection source for agent-related alerts'
                       Query = @'
AlertInfo
| where Timestamp > ago(90d)
| where DetectionSource in ("Security for AI", "Microsoft Defender for AI Services")
   or ServiceSource == "Microsoft Data Loss Prevention"
| summarize Alerts = count(), First = min(Timestamp), Last = max(Timestamp) by ServiceSource, DetectionSource, Category, Title
| order by Alerts desc
'@ },
    [pscustomobject]@{ Category = 'Runtime protection'; Name = 'Runtime protection: audit and block'
                       Description = 'Real-time protection outcomes per agent, split into audit and block'
                       Query = @'
BehaviorInfo
| where Timestamp > ago(30d) and ActionType startswith "BehaviorAgentRTP"
| join kind=inner (
    BehaviorEntities
    | where EntityType == "AIAgent"
    | extend f = parse_json(AdditionalFields)
    | project BehaviorId, AgentId = tostring(f.AgentId), AgentName = tostring(f.AgentName), HostingPlatform = tostring(f.HostingPlatformType)
  ) on BehaviorId
| summarize Audits = countif(ActionType == "BehaviorAgentRTPAudit"), Blocks = countif(ActionType == "BehaviorAgentRTPBlock"),
            Categories = make_set(tostring(Categories)), Users = dcount(AccountUpn), Last = max(Timestamp)
    by AgentId, AgentName, HostingPlatform
| order by Blocks desc, Audits desc
'@ },
    [pscustomobject]@{ Category = 'Runtime protection'; Name = 'Runtime protection: followed by agent actions'
                       Description = 'Runtime protection detections followed by actions from the same agent: tool calls and invocations that still ran in the minutes after a block or audit event, with the user match'
                       Query = @'
let window = 30d;
let lookahead = 30m;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(AgentId, tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
// Runtime protection records carry no conversation id; the agent, user, and URL are entities of the behavior
let detections = BehaviorInfo
| where Timestamp > ago(window) and ActionType startswith "BehaviorAgentRTP"
| project BehaviorId, DetectionTime = Timestamp, Detection = ActionType, Description, Categories = tostring(Categories), AttackTechniques = tostring(AttackTechniques)
| join kind=inner (
    BehaviorEntities
    | where Timestamp > ago(window) and ActionType startswith "BehaviorAgentRTP"
    | extend f = parse_json(AdditionalFields)
    | summarize AgentKey = take_anyif(tostring(f.AgentId), EntityType == "AIAgent"),
                DetectedAgent = take_anyif(tostring(f.AgentName), EntityType == "AIAgent"),
                AgentPlatform = take_anyif(tostring(f.HostingPlatformType), EntityType == "AIAgent"),
                DetectionUserId = take_anyif(tostring(f.AadUserId), EntityType == "User"),
                DetectionUser = take_anyif(coalesce(AccountUpn, tostring(f.Upn)), EntityType == "User"),
                DetectionUrls = make_set_if(tostring(f.Url), EntityType == "Url", 5),
                DetectionIPs = make_set_if(tostring(f.Address), EntityType == "Ip", 5)
        by BehaviorId
  ) on BehaviorId
| where isnotempty(AgentKey)
| join kind=leftouter agentKeys on $left.AgentKey == $right.Key
| extend AgentId = coalesce(AgentId, AgentKey)
| project-away Key, BehaviorId1;
// The user is only on the invocation record; tool executions inherit it through the conversation
let conversations = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "CopilotInteraction")
| extend Conversation = tostring(RawEventData.ConversationId), UserUpn = tostring(RawEventData.UserId)
| where isnotempty(Conversation) and isnotempty(AccountObjectId)
| summarize arg_min(Timestamp, AccountObjectId, UserUpn) by Conversation
| project Conversation, ActionUserId = AccountObjectId, ActionUser = UserUpn;
let actions = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer", "InvokeAgent")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId)),
         Tool = tostring(RawEventData.ToolName), McpServer = tostring(RawEventData.ToolServerName),
         Conversation = tostring(RawEventData.ConversationId), Error = tostring(RawEventData.ErrorMessage)
| where isnotempty(EventId)
| project ActionTime = Timestamp, ActionType, EventId, K, P, B, Tool, McpServer, Conversation, Error;
let actionsDirect = union
    (actions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (actions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let actionsByAgent = union
    actionsDirect,
    (actions | join kind=leftanti actionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key),
    (actions | join kind=leftanti actionsDirect on EventId | where isnotempty(K) | extend AgentId = K)
| summarize arg_max(ActionTime, *) by AgentId, EventId
| join kind=leftouter conversations on Conversation
| project AgentId, ActionTime, ActionType, Tool, McpServer, Conversation, Error, ActionUserId, ActionUser;
detections
| join kind=inner actionsByAgent on AgentId
| where ActionTime between (DetectionTime .. DetectionTime + lookahead)
| extend SameUser = isnotempty(DetectionUserId) and DetectionUserId == ActionUserId
| summarize ActionsAfter = count(), ToolCallsAfter = countif(ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")), InvocationsAfter = countif(ActionType == "InvokeAgent"),
            ActionsBySameUser = countif(SameUser), SameUserUpn = take_anyif(ActionUser, SameUser), FailedActions = countif(isnotempty(Error)),
            ToolsAfter = make_set_if(Tool, isnotempty(Tool), 20), McpServersAfter = make_set_if(McpServer, isnotempty(McpServer), 10),
            UsersAfter = make_set_if(ActionUser, isnotempty(ActionUser), 10), Conversations = dcountif(Conversation, isnotempty(Conversation)),
            FirstActionAfter = min(ActionTime), LastActionAfter = max(ActionTime)
    by BehaviorId, DetectionTime, Detection, Description, Categories, AttackTechniques, DetectedAgent, AgentPlatform, DetectionUser, DetectionUserId,
       DetectionUrls = tostring(DetectionUrls), DetectionIPs = tostring(DetectionIPs), AgentId
| extend SecondsToFirstAction = datetime_diff("second", FirstActionAfter, DetectionTime)
| project DetectionTime, Detection, DetectedAgent, AgentPlatform, DetectionUser = coalesce(DetectionUser, SameUserUpn, DetectionUserId), Description, Categories, AttackTechniques, DetectionUrls, DetectionIPs,
          ActionsAfter, ToolCallsAfter, InvocationsAfter, ActionsBySameUser, FailedActions, SecondsToFirstAction, ToolsAfter, McpServersAfter, UsersAfter, Conversations,
          FirstActionAfter, LastActionAfter, AgentId, BehaviorId
| order by Detection desc, ToolCallsAfter desc, ActionsBySameUser desc, DetectionTime desc
'@ },
    [pscustomobject]@{ Category = 'Runtime protection'; Name = 'Runtime protection: repeat offenders'
                       Description = 'Users who repeatedly trigger runtime protection, across how many agents, with blocks against audits, attack categories, source addresses, and the identity context of the user'
                       Query = @'
let window = 30d;
let minDetections = 3;
let entities = BehaviorEntities
| where Timestamp > ago(window) and ActionType startswith "BehaviorAgentRTP"
| extend f = parse_json(AdditionalFields)
| summarize UserId = take_anyif(tostring(f.AadUserId), EntityType == "User"),
            UserUpn = take_anyif(coalesce(AccountUpn, tostring(f.Upn)), EntityType == "User"),
            Agent = take_anyif(tostring(f.AgentName), EntityType == "AIAgent"),
            AgentKey = take_anyif(tostring(f.AgentId), EntityType == "AIAgent"),
            AgentPlatform = take_anyif(tostring(f.HostingPlatformType), EntityType == "AIAgent"),
            Urls = make_set_if(tostring(f.Url), EntityType == "Url", 5),
            IPs = make_set_if(tostring(f.Address), EntityType == "Ip", 5)
    by BehaviorId;
let identities = IdentityInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AccountObjectId
| project UserId = AccountObjectId, IdentityUpn = AccountUpn, DisplayName = AccountDisplayName, Department, JobTitle, IsAccountEnabled,
          UserRiskLevel = tostring(column_ifexists("RiskLevel", "")), UserRiskStatus = tostring(column_ifexists("RiskStatus", "")), UserCriticality = toint(column_ifexists("CriticalityLevel", int(null))),
          UserRoles = tostring(AssignedRoles);
BehaviorInfo
| where Timestamp > ago(window) and ActionType startswith "BehaviorAgentRTP"
| project BehaviorId, Timestamp, Detection = ActionType, Categories = tostring(Categories), AttackTechniques = tostring(AttackTechniques)
| join kind=inner entities on BehaviorId
| where isnotempty(UserId)
| summarize Detections = dcount(BehaviorId), Blocks = dcountif(BehaviorId, Detection == "BehaviorAgentRTPBlock"), Audits = dcountif(BehaviorId, Detection == "BehaviorAgentRTPAudit"),
            AgentCount = dcount(AgentKey), Agents = make_set(Agent, 15), Platforms = make_set(AgentPlatform),
            Categories = make_set(Categories), AttackTechniques = make_set_if(AttackTechniques, AttackTechniques != "[]"),
            Urls = make_set(Urls, 10), IPs = make_set(IPs, 10), ActiveDays = dcount(bin(Timestamp, 1d)),
            UserUpn = take_anyif(UserUpn, isnotempty(UserUpn)), FirstDetection = min(Timestamp), LastDetection = max(Timestamp)
    by UserId
| where Detections >= minDetections
| join kind=leftouter identities on UserId
| extend Pattern = case(Blocks > 0 and AgentCount > 1, "Blocked on several agents",
                        Blocks > 0, "Blocked repeatedly on one agent",
                        AgentCount > 1, "Audited on several agents",
                        "Audited repeatedly on one agent")
| project Pattern, User = coalesce(UserUpn, IdentityUpn, UserId), DisplayName, Department, JobTitle, IsAccountEnabled, UserRiskLevel, UserRiskStatus, UserCriticality, UserRoles,
          Detections, Blocks, Audits, AgentCount, Agents, Platforms, Categories, AttackTechniques, Urls, IPs, ActiveDays, FirstDetection, LastDetection, UserId
| order by Blocks desc, AgentCount desc, Detections desc
'@ },
    [pscustomobject]@{ Category = 'Posture'; Name = 'Agents with unused high permissions'
                       Description = 'Agents holding high-privilege permissions or directory roles that show no evidence of use: permissions never seen in a Graph token, idle identities, and idle agents'
                       Query = @'
// Graph tokens list delegated scopes only; application permissions leave Scopes empty, so GraphResourcesCalled is given to judge those by the endpoints the identity reached
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let agentApps = agents
| extend AppIds = pack_array(tostring(EntraAgentID), tostring(EntraBlueprintID))
| mv-expand AppId = AppIds to typeof(string)
| where isnotempty(AppId)
| distinct AgentId, AppId;
let apps = OAuthAppInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by OAuthAppId
| join kind=inner agentApps on $left.OAuthAppId == $right.AppId;
let granted = apps
| extend Perms = iff(array_length(Permissions) > 0, Permissions, dynamic([null]))
| mv-expand p = Perms
| summarize HighPermissions = make_set_if(tostring(p.PermissionValue), tostring(p.PrivilegeLevel) == "High"),
            HighPermissionDetail = make_set_if(strcat(tostring(p.PermissionValue), " [", tostring(p.PermissionType), "]"), tostring(p.PrivilegeLevel) == "High"),
            AppPrivilegeLevel = make_set(PrivilegeLevel), AdminConsented = max(IsAdminConsented), Apps = make_set(AppName)
    by AgentId;
let roles = apps
| mv-expand Role = AssignedRoles to typeof(string)
| where isnotempty(Role)
| summarize DirectoryRoles = make_set(Role) by AgentId;
let graphUse = GraphAPIAuditEvents
| where Timestamp > ago(window)
| join kind=inner agentApps on $left.ApplicationId == $right.AppId
| extend Path = tostring(parse_url(RequestUri).Path)
| extend Resource = tolower(tostring(split(Path, "/")[2]))
| summarize GraphCalls = count(), GraphWrites = countif(RequestMethod in ("POST", "PUT", "PATCH", "DELETE")), GraphFailures = countif(toint(ResponseStatusCode) >= 400),
            GraphResourcesCalled = make_set_if(Resource, isnotempty(Resource), 25), LastGraphCall = max(Timestamp)
    by AgentId;
let scopesUsed = GraphAPIAuditEvents
| where Timestamp > ago(window) and isnotempty(Scopes)
| join kind=inner agentApps on $left.ApplicationId == $right.AppId
| mv-expand Scope = split(tostring(Scopes), " ") to typeof(string)
| where isnotempty(Scope)
| summarize GraphScopesUsed = make_set(Scope) by AgentId;
let signIns = EntraIdSpnSignInEvents
| where Timestamp > ago(window)
| extend SignInKey = iff(ServicePrincipalId in ((agentApps | project AppId)), ServicePrincipalId, ApplicationId)
| join kind=inner agentApps on $left.SignInKey == $right.AppId
| summarize SignIns = count(), LastSignIn = max(Timestamp) by AgentId;
let actions = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId))
| where isnotempty(EventId)
| project Timestamp, ActionType, EventId, K, P, B;
let actionsDirect = union
    (actions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (actions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let activity = union
    actionsDirect,
    (actions | join kind=leftanti actionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(Timestamp, ActionType) by AgentId, EventId
| summarize Invocations = countif(ActionType == "InvokeAgent"), ToolCalls = countif(ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")), LastActivity = max(Timestamp) by AgentId;
agents
| join kind=inner granted on AgentId
| join kind=leftouter roles on AgentId
| where array_length(HighPermissions) > 0 or array_length(DirectoryRoles) > 0 or tostring(AppPrivilegeLevel) has "High"
| join kind=leftouter graphUse on AgentId
| join kind=leftouter scopesUsed on AgentId
| join kind=leftouter signIns on AgentId
| join kind=leftouter activity on AgentId
| extend GraphCalls = coalesce(GraphCalls, 0), SignIns = coalesce(SignIns, 0), Invocations = coalesce(Invocations, 0), ToolCalls = coalesce(ToolCalls, 0),
         HighPermissionsSeenInTokens = set_intersect(HighPermissions, coalesce(GraphScopesUsed, dynamic([]))),
         HighPermissionsNotSeen = set_difference(HighPermissions, coalesce(GraphScopesUsed, dynamic([])))
| extend Finding = case(GraphCalls == 0 and SignIns == 0 and Invocations == 0 and ToolCalls == 0, "Privileged and completely idle",
                        GraphCalls == 0 and SignIns == 0, "Privileged identity idle, agent in use",
                        array_length(HighPermissionsNotSeen) > 0 and array_length(HighPermissionsSeenInTokens) == 0, "No high permission seen in any token",
                        array_length(HighPermissionsNotSeen) > 0, "Some high permissions never seen in a token",
                        "")
| where isnotempty(Finding)
| project Finding, Agent = Name, Platform, PublishedStatus, LifecycleStatus, AppPrivilegeLevel, AdminConsented,
          HighPermissionsNotSeen, HighPermissionsSeenInTokens, HighPermissionDetail, DirectoryRoles,
          GraphCalls, GraphWrites = coalesce(GraphWrites, 0), GraphFailures = coalesce(GraphFailures, 0), GraphResourcesCalled, GraphScopesUsed,
          SignIns, Invocations, ToolCalls, LastGraphCall, LastSignIn, LastActivity, Apps, Owners, AgentId, EntraAgentID, EntraBlueprintID
| order by case(Finding startswith "Privileged and", 1, Finding startswith "Privileged identity", 2, Finding startswith "No high", 3, 4) asc, array_length(HighPermissionsNotSeen) desc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Posture'; Name = 'Copilot Studio agents without authentication'
                       Description = 'Copilot Studio agents reachable without a user principal: authentication setting of None (anyone with the link can chat), public channels, what an anonymous caller can reach, posture indicators, and whether any activity without a user principal was logged'
                       Query = @'
// Purview audits Copilot Studio interactions for authenticated users only, so anonymous sessions produce no CopilotInteraction record; the configuration in the registry is the reliable signal and NoPrincipalEvents covers agent-to-agent and system invocations
let window = 30d;
let publicChannels = dynamic(["webchat", "directline", "customwebsite", "demowebsite", "web", "facebook", "telephony", "whatsapp", "sms", "slack"]);
let agents = AgentsInfo
| where Timestamp > ago(window) and Platform == "Copilot Studio"
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId)
| mv-apply a = coalesce(r.governanceMetadata.authenticationSettings, dynamic([])) on (summarize AuthTypes = make_set(tostring(a.Type)), MultiTenant = max(tobool(a.MultiTenantSupport)))
| extend AuthenticationType = case(array_length(AuthTypes) == 0, "Not reported", set_has_element(AuthTypes, "None"), "None", strcat_array(AuthTypes, ", "))
| mv-apply ch = coalesce(Channels, dynamic([])) on (summarize ChannelList = make_set(tolower(tostring(ch))), PublicChannels = make_set_if(tolower(tostring(ch)), tolower(tostring(ch)) in (publicChannels)))
| mv-apply t = coalesce(DeclaredTools, dynamic([])) on (summarize Tools = make_set(strcat(tostring(t.type), ":", tostring(t.name))), ToolAuth = make_set_if(tostring(t.authenticationUsed.type), isnotempty(tostring(t.authenticationUsed.type))))
| mv-apply m = coalesce(McpServers, dynamic([])) on (summarize McpServerNames = make_set(tostring(m.name)))
| mv-apply k = coalesce(DeclaredDataSources, dynamic([])) on (summarize KnowledgeSources = make_set(coalesce(tostring(k.name), tostring(k.type)), 15))
| extend EntraAgentID = tostring(EntraAgentID), EntraBlueprintID = tostring(EntraBlueprintID), ObservabilityID = tostring(ObservabilityID), BotId = tostring(r.botId), SourceAgentId = tostring(SourceAgentId);
let agentKeys = agents
| extend Keys = pack_array(ObservabilityID, EntraAgentID, BotId, SourceAgentId, Name)
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let posture = ExposureGraphNodes
| where NodeLabel in ("ai-agent", "copilot-studio-ai-agent")
| extend p = NodeProperties.rawData
| extend Keys = pack_array(tostring(p.aiAgentMetadata.id), tostring(p.aiAgentMetadata.entraAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| join kind=inner (agents | project AgentId, Key = AgentId) on Key
| summarize NoAuthenticationIndicator = max(isnotnull(p.noAuthenticationIndicator)), NoGuardrailsIndicator = max(isnotnull(p.noGuardrailsIndicator)), WeakInstructionsIndicator = max(isnotnull(p.weakInstructionsIndicator)),
            PrivilegedBusinessAccess = max(isnotnull(p.privilegedBusinessSystemAccessIndicator)), BlastRadius = max(tostring(p.blastRadiusIndicator.blastRadiusLevel)) by AgentId;
let activity = CloudAppEvents
// Tool executions never carry a user and are excluded; only interactions and invocations can show a missing principal
| where Timestamp > ago(window) and ActionType in ("CopilotInteraction", "InvokeAgent")
| extend d = RawEventData, c = RawEventData.CopilotEventData
| extend K = iff(ActionType == "InvokeAgent", tostring(d.TargetAgentId), tostring(d.AgentId)), P = iff(ActionType == "InvokeAgent", tostring(d.PlatformTargetAgentId), tostring(d.PlatformAgentId)),
         N = coalesce(iff(ActionType == "InvokeAgent", tostring(d.TargetAgentName), tostring(d.AgentName)), tostring(c.TargetAgentName)),
         User = tostring(d.UserId), Host = coalesce(tostring(c.AppHost), tostring(d.ChannelName)), EventId = tostring(d.Id)
| extend Keys = pack_array(K, P, N)
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| join kind=inner agentKeys on Key
| summarize arg_max(Timestamp, User, Host, ActionType) by AgentId, EventId
| summarize Events = count(), EventsWithUser = countif(User has "@"), NoPrincipalEvents = countif(not(User has "@")),
            NoPrincipalActors = make_set_if(User, not(User has "@") and isnotempty(User), 5), NoPrincipalHosts = make_set_if(Host, not(User has "@"), 5),
            Users = dcountif(User, User has "@"), Hosts = make_set_if(Host, isnotempty(Host), 8), LastEvent = max(Timestamp)
    by AgentId;
let userSignIns = EntraIdSignInEvents
| where Timestamp > ago(window)
| join kind=inner (agents | where isnotempty(EntraBlueprintID) | project AgentId, EntraBlueprintID) on $left.ApplicationId == $right.EntraBlueprintID
| summarize UserSignIns = count(), SignedInUsers = dcount(AccountObjectId) by AgentId;
agents
| join kind=leftouter posture on AgentId
| join kind=leftouter activity on AgentId
| join kind=leftouter userSignIns on AgentId
| extend Events = coalesce(Events, 0), NoPrincipalEvents = coalesce(NoPrincipalEvents, 0), Users = coalesce(Users, 0), UserSignIns = coalesce(UserSignIns, 0),
         PublicChannelCount = coalesce(array_length(PublicChannels), 0), ToolCount = coalesce(array_length(Tools), 0) + coalesce(array_length(McpServerNames), 0), KnowledgeCount = coalesce(array_length(KnowledgeSources), 0)
| where AuthenticationType in ("None", "Not reported") or coalesce(NoAuthenticationIndicator, false) or NoPrincipalEvents > 0
| extend Finding = case(AuthenticationType == "None" and PublishedStatus =~ "Published" and PublicChannelCount > 0, "No authentication, published on a public channel",
                        AuthenticationType == "None" and PublishedStatus =~ "Published", "No authentication, published",
                        AuthenticationType == "None", "No authentication, not published",
                        coalesce(NoAuthenticationIndicator, false), "No-authentication indicator in the exposure graph",
                        NoPrincipalEvents > 0, "Activity without a user principal (agent or system invocations)",
                        "Authentication setting not reported")
| extend Severity = case(Finding startswith "No authentication, published" and (ToolCount > 0 or KnowledgeCount > 0 or coalesce(PrivilegedBusinessAccess, false)), "High",
                         Finding startswith "No authentication, published", "Medium",
                         Finding startswith "No authentication" or Finding startswith "No-authentication", "Medium",
                         "Low")
| project Severity, Finding, Agent = Name, AuthenticationType, MultiTenant, PublishedStatus, LifecycleStatus, Channels = ChannelList, PublicChannels,
          Tools, ToolAuth, McpServerNames, KnowledgeSources,
          NoAuthenticationIndicator, NoGuardrailsIndicator, WeakInstructionsIndicator, PrivilegedBusinessAccess, BlastRadius,
          Events, EventsWithUser, NoPrincipalEvents, NoPrincipalActors, NoPrincipalHosts, Users, Hosts, LastEvent, UserSignIns, SignedInUsers,
          Owners, CreatedDateTime, LastUpdatedDateTime, AgentId, EntraAgentID, EntraBlueprintID, BotId
| order by case(Severity == "High", 1, Severity == "Medium", 2, 3) asc, Events desc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Posture'; Name = 'Agent risk indicators'
                       Description = 'Defender''s posture risk indicators per agent from the exposure graph: active threat, weak instructions, privileged access, high autonomy and others. Agents that carry only "Published agent" are left out.'
                       Query = @'
// Security Exposure Management keeps the indicators as flags on each agent's node; Defender's risk level and their severities are not in the data
ExposureGraphNodes
| where NodeLabel in ("ai-agent", "copilot-studio-ai-agent")
| extend raw = todynamic(NodeProperties).rawData
| mv-apply k = bag_keys(raw) to typeof(string) on (where k endswith "Indicator" and isnotnull(raw[k]) and tostring(raw[k]) != "false" | summarize Indicators = make_list(k))
| mv-apply e = EntityIds on (summarize CatalogIds = make_set_if(extract(@"titleid=([^;]+)", 1, tostring(e.id)), tostring(e.type) == "A365RegistryAIAgentId"))
| extend Notable = array_length(set_difference(Indicators, dynamic(["publishedAgentIndicator"]))), ActiveThreat = set_has_element(Indicators, "activeThreatIndicator")
| where Notable > 0
| project ActiveThreat, Notable, Agent = coalesce(tostring(raw.aiAgentMetadata.name), NodeName), Platform = tostring(raw.aiAgentMetadata.platform),
          PublishedStatus = tostring(raw.aiAgentMetadata.publishedStatus), Indicators, CatalogIds, EntraAgentId = tostring(raw.aiAgentMetadata.entraAgentId)
| order by ActiveThreat desc, Notable desc, Agent asc
'@ },
    [pscustomobject]@{ Category = 'Access'; Name = 'Agent identity sign-ins from new locations'
                       Description = 'Agent and blueprint service principals signing in from a country, network, or to a resource not seen in their baseline period, with failures and the registry agent behind the identity'
                       Query = @'
let window = 30d;
let recent = 7d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend AgentId = tostring(AgentId);
let agentApps = agents
| extend Ids = pack_array(pack("Id", tostring(EntraAgentID), "Kind", "Agent identity"), pack("Id", tostring(EntraBlueprintID), "Kind", "Blueprint"))
| mv-expand i = Ids
| extend AppKey = tostring(i.Id), IdentityKind = tostring(i.Kind)
| where isnotempty(AppKey)
| summarize Agents = make_set(Name, 10), AgentCount = dcount(AgentId), Platforms = make_set(Platform), IdentityKind = take_any(IdentityKind) by AppKey;
let signIns = EntraIdSpnSignInEvents
| where Timestamp > ago(window)
| extend AppKey = case(ServicePrincipalId in ((agentApps | project AppKey)), ServicePrincipalId, ApplicationId in ((agentApps | project AppKey)), ApplicationId, "")
| where isnotempty(AppKey)
// The leading address groups (IPv4 /16, IPv6 /48) approximate the network, which tolerates address rotation inside one provider range
| extend Network = iff(IPAddress contains ":", strcat_array(array_slice(split(IPAddress, ":"), 0, 2), ":"), strcat_array(array_slice(split(IPAddress, "."), 0, 1), "."))
| project Timestamp, AppKey, ServicePrincipalName, ApplicationId, ServicePrincipalId, IPAddress, Network, Country, City, ResourceDisplayName, UserAgent, ErrorCode, IsConfidentialClient;
let baseline = signIns
| where Timestamp <= ago(recent)
| summarize BaselineSignIns = count(), BaselineCountries = make_set_if(Country, isnotempty(Country)), BaselineNetworks = make_set(Network),
            BaselineResources = make_set(ResourceDisplayName), BaselineDays = dcount(bin(Timestamp, 1d))
    by AppKey;
signIns
| where Timestamp > ago(recent)
| summarize RecentSignIns = count(), Failures = countif(ErrorCode != 0), ErrorCodes = make_set_if(ErrorCode, ErrorCode != 0),
            Countries = make_set_if(Country, isnotempty(Country)), Networks = make_set(Network), IPs = make_set(IPAddress, 25), Cities = make_set_if(City, isnotempty(City), 10),
            Resources = make_set(ResourceDisplayName), UserAgents = make_set_if(UserAgent, isnotempty(UserAgent), 5),
            FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by AppKey, ServicePrincipalName, ApplicationId, ServicePrincipalId
| join kind=leftouter baseline on AppKey
| extend NewCountries = set_difference(Countries, coalesce(BaselineCountries, dynamic([]))),
         NewNetworks = set_difference(Networks, coalesce(BaselineNetworks, dynamic([]))),
         NewResources = set_difference(Resources, coalesce(BaselineResources, dynamic([])))
| extend Finding = case(isnull(BaselineSignIns), "Identity has no sign-in baseline",
                        array_length(NewCountries) > 0, "New country",
                        array_length(NewResources) > 0, "New resource",
                        array_length(NewNetworks) > 0, "New network",
                        "")
| where isnotempty(Finding)
| join kind=leftouter agentApps on AppKey
| project Finding, ServicePrincipalName, IdentityKind, Agents, AgentCount, Platforms, NewCountries, NewResources, NewNetworks,
          RecentSignIns, Failures, ErrorCodes, Countries, Cities, IPs, Resources, UserAgents,
          BaselineSignIns = coalesce(BaselineSignIns, 0), BaselineDays = coalesce(BaselineDays, 0), BaselineCountries, BaselineResources,
          FirstSeen, LastSeen, ApplicationId, ServicePrincipalId
| order by case(Finding == "New country", 1, Finding == "New resource", 2, Finding == "New network", 3, 4) asc, Failures desc, RecentSignIns desc
'@ },
    [pscustomobject]@{ Category = 'Access'; Name = 'Agents accessed by risky users'
                       Description = 'Agents accessed by risky users: why the user is risky, and which conditional access policies applied to their sign-ins'
                       Query = @'
// Sign-in risk level and risk state columns are not aggregated here; the service fails on them at this volume and they are unpopulated in this tenant
let window = 30d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let agentApps = agents
| extend AppIds = pack_array(tostring(EntraAgentID), tostring(EntraBlueprintID))
| mv-expand AppId = AppIds to typeof(string)
| where isnotempty(AppId)
| distinct AgentId, AppId;
// Users flagged by Entra ID Protection or carrying a Defender identity risk score
let riskyUsers = IdentityInfo
| where Timestamp > ago(window) and Type == "User"
| summarize arg_max(Timestamp, *) by AccountObjectId
| where RiskLevel in~ ("Low", "Medium", "High") or RiskStatus in~ ("AtRisk", "ConfirmedCompromised")
| project AccountObjectId, AccountUpn, AccountDisplayName, RiskLevel, RiskStatus, RiskScore, RiskScoreUpdateTime, RiskLevelDetails, Department, JobTitle;
let riskyIds = riskyUsers | project AccountObjectId;
// Agent interactions by those users
let interactions = CloudAppEvents
| where Timestamp > ago(window)
| where ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction")
| where AccountObjectId in (riskyIds)
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId))
| where isnotempty(EventId)
| project Timestamp, AccountObjectId, EventId, K, P, B, ActionType, Channel = tostring(RawEventData.ChannelName);
let interactionsDirect = union
    (interactions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (interactions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let access = union
    interactionsDirect,
    (interactions | join kind=leftanti interactionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(Timestamp, ActionType, Channel) by AgentId, AccountObjectId, EventId
| summarize Interactions = count(), FirstAccess = min(Timestamp), LastAccess = max(Timestamp), Channels = make_set(Channel), ActionTypes = make_set(ActionType) by AgentId, AccountObjectId;
// Sign-ins of those users, reduced to the columns needed; sets are built from distinct values and policy arrays are deduplicated before expansion
let signIns = EntraIdSignInEvents
| where Timestamp > ago(window)
| where AccountObjectId in (riskyIds)
| project Timestamp, AccountObjectId, ApplicationId, RequestId, ErrorCode, Country, RiskEventTypes = tostring(RiskEventTypes), Policies = tostring(ConditionalAccessPolicies),
          CAStatus = case(tostring(ConditionalAccessStatus) == "0", "Success", tostring(ConditionalAccessStatus) == "1", "Failure", tostring(ConditionalAccessStatus) == "2", "Not applied", tostring(ConditionalAccessStatus));
let signInCounts = signIns
| summarize SignIns = dcount(RequestId), Failures = countif(ErrorCode != 0) by AccountObjectId;
let signInSets = signIns
| distinct AccountObjectId, Country, CAStatus
| summarize Countries = make_set(Country), CAStatusAllSignIns = make_set(CAStatus) by AccountObjectId;
let signInSummary = signInCounts
| join kind=leftouter signInSets on AccountObjectId
| project-away AccountObjectId1;
let riskEvents = signIns
| where isnotempty(RiskEventTypes) and RiskEventTypes != "[]"
| distinct AccountObjectId, RiskEventTypes
| mv-expand RiskEvent = parse_json(RiskEventTypes) to typeof(string)
| summarize RiskEventTypes = make_set(RiskEvent) by AccountObjectId;
let caAll = signIns
| where isnotempty(Policies) and Policies != "[]"
| distinct AccountObjectId, Policies
| mv-expand pol = parse_json(Policies)
| summarize CAPoliciesAllSignIns = make_set(strcat(tostring(pol.displayName), ": ", tostring(pol.result))) by AccountObjectId;
let agentSignIns = signIns
| join kind=inner agentApps on $left.ApplicationId == $right.AppId;
let caAgentCounts = agentSignIns
| summarize AgentAppSignIns = dcount(RequestId), CAStatusOnAgentApp = make_set(CAStatus) by AgentId, AccountObjectId;
let caAgentPolicies = agentSignIns
| where isnotempty(Policies) and Policies != "[]"
| distinct AgentId, AccountObjectId, Policies
| mv-expand pol = parse_json(Policies)
| summarize CAPoliciesOnAgentApp = make_set(strcat(tostring(pol.displayName), ": ", tostring(pol.result))),
            MfaEnforcedOnAgentApp = max(tostring(pol.enforcedGrantControls) has "Mfa" and tostring(pol.result) == "success")
    by AgentId, AccountObjectId;
// Alerts naming the user, as further explanation of the risk
let userAlerts = AlertEvidence
| where Timestamp > ago(window) and EntityType == "User"
| where AccountObjectId in (riskyIds)
| join kind=inner (AlertInfo | where Timestamp > ago(window) | project AlertId, Title, Severity) on AlertId
| summarize UserAlerts = make_set(strcat(Severity, ": ", Title), 10) by AccountObjectId;
access
| join kind=inner riskyUsers on AccountObjectId
| join kind=inner (agents | project AgentId, Agent = Name, Platform, PublishedStatus) on AgentId
| join kind=leftouter signInSummary on AccountObjectId
| join kind=leftouter riskEvents on AccountObjectId
| join kind=leftouter caAll on AccountObjectId
| join kind=leftouter caAgentCounts on AgentId, AccountObjectId
| join kind=leftouter caAgentPolicies on AgentId, AccountObjectId
| join kind=leftouter userAlerts on AccountObjectId
| project User = AccountDisplayName, UserUpn = AccountUpn, Department, JobTitle,
          RiskLevel, RiskStatus, RiskScore, RiskScoreUpdateTime, RiskEventTypes, UserAlerts,
          Agent, Platform, PublishedStatus, Interactions, FirstAccess, LastAccess, Channels, ActionTypes,
          AgentAppSignIns = coalesce(AgentAppSignIns, 0), CAStatusOnAgentApp, CAPoliciesOnAgentApp, MfaEnforcedOnAgentApp,
          CAStatusAllSignIns, CAPoliciesAllSignIns, SignIns, Failures, Countries,
          AccountObjectId, AgentId
| order by RiskLevel asc, RiskScore desc, Interactions desc
'@ },
    [pscustomobject]@{ Category = 'Tools and MCP'; Name = 'MCP server inventory'
                       Description = 'MCP server inventory: every server declared in the registry, observed in tool executions, or mapped in the exposure graph, with the agents sharing it, tools, users, approval mode, authentication, and first seen date'
                       Query = @'
// The registry and the exposure graph hold display names while tool executions hold runtime names, so one server can appear under both names; Sources shows where each name was seen
let window = 30d;
let recent = 7d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| summarize AgentId = take_any(AgentId), Agent = take_any(Name) by Key;
let declared = agents
| extend Servers = array_concat(coalesce(McpServers, dynamic([])), coalesce(r.mcpServers, dynamic([])))
| mv-expand m = Servers
| extend Server = tostring(m.name)
| where isnotempty(Server)
| project ServerKey = tolower(Server), Server, Source = "Registry", Agent = Name, Platform, Endpoint = tostring(coalesce(m.endpoint, m.url, m.command)),
          ApprovalMode = tostring(m.approvalModeKind), Authentication = tostring(m.authenticationUsed.type), Tool = "", User = "", Seen = todatetime(CreatedDateTime), Calls = 0, Errors = 0;
let conversations = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "CopilotInteraction")
| extend Conversation = tostring(RawEventData.ConversationId), UserUpn = tostring(RawEventData.UserId)
| where isnotempty(Conversation) and isnotempty(UserUpn)
| summarize arg_min(Timestamp, UserUpn) by Conversation
| project Conversation, UserUpn;
let observed = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend EventId = tostring(RawEventData.Id), K = tostring(RawEventData.AgentId), P = tostring(RawEventData.PlatformAgentId),
         Tool = tostring(RawEventData.ToolName), ToolType = tostring(RawEventData.ToolType), ServerName = tostring(RawEventData.ToolServerName),
         Conversation = tostring(RawEventData.ConversationId), Error = tostring(RawEventData.ErrorMessage)
| where ToolType startswith "MCP" or isnotempty(ServerName)
| extend Server = coalesce(ServerName, tostring(split(Tool, ":")[0]))
| where isnotempty(Server) and isnotempty(EventId)
| summarize arg_max(Timestamp, *) by EventId
| extend AgentKey = coalesce(K, P)
| join kind=leftouter agentKeys on $left.AgentKey == $right.Key
| join kind=leftouter conversations on Conversation
| project ServerKey = tolower(Server), Server, Source = "Tool executions", Agent = coalesce(Agent, AgentKey), Platform = "", Endpoint = "",
          ApprovalMode = "", Authentication = "", Tool, User = UserUpn, Seen = Timestamp, Calls = 1, Errors = tolong(isnotempty(Error));
let graph = ExposureGraphEdges
| where EdgeLabel == "uses" and TargetNodeLabel == "mcp/server"
| project ServerKey = tolower(TargetNodeName), Server = TargetNodeName, Source = "Exposure graph", Agent = SourceNodeName, Platform = "", Endpoint = "",
          ApprovalMode = "", Authentication = "", Tool = "", User = "", Seen = datetime(null), Calls = 0, Errors = 0;
union declared, observed, graph
| summarize Server = take_any(Server), Sources = make_set(Source), AgentCount = dcount(Agent), Agents = make_set(Agent, 25), Platforms = make_set_if(Platform, isnotempty(Platform)),
            Endpoints = make_set_if(Endpoint, isnotempty(Endpoint), 5), ApprovalModes = make_set_if(ApprovalMode, isnotempty(ApprovalMode)), Authentication = make_set_if(Authentication, isnotempty(Authentication)),
            Calls = sum(Calls), Errors = sum(Errors), Tools = make_set_if(Tool, isnotempty(Tool), 25), Users = make_set_if(User, isnotempty(User), 15),
            FirstSeen = min(Seen), LastCall = maxif(Seen, Source == "Tool executions")
    by ServerKey
| extend Flags = pack_array(
    iff(AgentCount >= 3, "Shared by several agents", ""),
    iff(FirstSeen > ago(recent), "First seen in the recent period", ""),
    iff(tostring(ApprovalModes) has "never", "Runs without user approval", ""),
    iff(tostring(Sources) == '["Tool executions"]', "Observed under a name not in the registry", ""),
    iff(Calls == 0, "No executions in the period", ""))
| mv-apply Flag = Flags to typeof(string) on (summarize Flags = make_list_if(Flag, isnotempty(Flag)))
| project Server, Sources, AgentCount, Agents, Flags, Calls, Errors, Tools, Users, ApprovalModes, Authentication, Endpoints, Platforms, FirstSeen, LastCall
| order by AgentCount desc, Calls desc
'@ },
    [pscustomobject]@{ Category = 'Tools and MCP'; Name = 'First seen tools by agent'
                       Description = 'Tools an agent executed in the recent period that it never executed in its baseline period, with the users behind the calls and the tools and MCP servers the registry declares'
                       Query = @'
// The registry holds display names while activity records hold runtime names, so DeclaredNameMatch is only an exact-name hint; compare against DeclaredTools and DeclaredMcpServers
let window = 30d;
let recent = 7d;
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let declared = agents
| mv-apply t = coalesce(DeclaredTools, dynamic([])) on (summarize DeclaredToolNames = make_set(tolower(tostring(t.name))))
| mv-apply m = coalesce(McpServers, dynamic([])) on (summarize DeclaredMcpServers = make_set(tolower(tostring(m.name))))
| project AgentId, Agent = Name, Platform, Owners, DeclaredToolNames, DeclaredMcpServers;
// The user is only on the invocation record; tool executions inherit it through the conversation
let conversations = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "CopilotInteraction")
| extend Conversation = tostring(RawEventData.ConversationId), UserUpn = tostring(RawEventData.UserId)
| where isnotempty(Conversation) and isnotempty(AccountObjectId)
| summarize arg_min(Timestamp, UserUpn) by Conversation
| project Conversation, UserUpn;
let toolCalls = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend EventId = tostring(RawEventData.Id), K = tostring(RawEventData.AgentId), P = tostring(RawEventData.PlatformAgentId), B = tostring(RawEventData.AgentBlueprintId),
         Tool = tostring(RawEventData.ToolName), ToolType = tostring(RawEventData.ToolType), McpServer = tostring(RawEventData.ToolServerName),
         Conversation = tostring(RawEventData.ConversationId), Error = tostring(RawEventData.ErrorMessage)
| where isnotempty(EventId) and isnotempty(Tool)
// The same MCP tool is logged both as server:tool and as tool with a separate server name
| extend Tool = iff(Tool contains ":" or isempty(McpServer), Tool, strcat(McpServer, ":", Tool))
| project Timestamp, EventId, K, P, B, Tool, ToolType, McpServer, Conversation, Error;
let toolCallsDirect = union
    (toolCalls | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (toolCalls | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let attributed = union
    toolCallsDirect,
    (toolCalls | join kind=leftanti toolCallsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(Timestamp, *) by AgentId, EventId;
let baselineTools = attributed
| where Timestamp <= ago(recent)
| summarize BaselineCalls = count() by AgentId, Tool;
let baselineAgents = baselineTools
| summarize BaselineToolCount = dcount(Tool), BaselineTotalCalls = sum(BaselineCalls) by AgentId;
attributed
| where Timestamp > ago(recent)
| join kind=leftanti baselineTools on AgentId, Tool
| join kind=leftouter conversations on Conversation
| summarize Calls = count(), Errors = countif(isnotempty(Error)), Users = make_set_if(UserUpn, isnotempty(UserUpn), 10),
            ToolTypes = make_set_if(ToolType, isnotempty(ToolType)), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
    by AgentId, Tool, McpServer
| join kind=leftouter baselineAgents on AgentId
| join kind=leftouter declared on AgentId
| extend Finding = iff(isnull(BaselineToolCount), "Agent has no tool baseline", "New tool for an established agent"),
         DeclaredNameMatch = set_has_element(coalesce(DeclaredToolNames, dynamic([])), tolower(Tool))
                              or set_has_element(coalesce(DeclaredMcpServers, dynamic([])), tolower(coalesce(McpServer, tostring(split(Tool, ":")[0]))))
| project Finding, Agent, Platform, Tool, McpServer, ToolTypes, Calls, Errors, Users, FirstSeen, LastSeen, DeclaredNameMatch, DeclaredTools = DeclaredToolNames, DeclaredMcpServers,
          BaselineToolCount = coalesce(BaselineToolCount, 0), BaselineTotalCalls = coalesce(BaselineTotalCalls, 0), Owners, AgentId
| order by Finding desc, DeclaredNameMatch asc, Calls desc
'@ },
    [pscustomobject]@{ Category = 'Data security'; Name = 'Sensitive data agents with external reach'
                       Description = 'Agents involved in DLP matches on the AI workload, with the policies, files, labels, and enforcement, set against the external resources the same agent can reach'
                       Query = @'
// DLP records carry no agent id; a match is attributed to the agent the same user interacted with closest in time, within the correlation window
let window = 30d;
let correlation = 5m;
let isMicrosoft = (h: string) {
    h matches regex @"(^|\.)(microsoft\.com|cloud\.microsoft|core\.microsoft|office\.com|office365\.com|sharepoint\.com|onmicrosoft\.com|microsoftonline\.com|azure\.com|azure\.net|windows\.net|live\.com|bing\.com|powerapps\.com|powerplatform\.com|dynamics\.com|azureml\.ms|microsoft)$"
};
let agents = AgentsInfo
| where Timestamp > ago(window)
| summarize arg_max(Timestamp, *) by AgentId
| extend r = RawAgentInfo, AgentId = tostring(AgentId);
let agentKeys = agents
| extend Keys = pack_array(tostring(ObservabilityID), tostring(EntraAgentID), tostring(r.botId), tostring(SourceAgentId))
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| distinct AgentId, Key;
let blueprintKeys = agents
| where isnotempty(EntraBlueprintID)
| summarize AgentId = take_any(AgentId), Agents = dcount(AgentId) by Key = tostring(EntraBlueprintID)
| where Agents == 1
| project AgentId, Key;
let interactions = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("InvokeAgent", "CopilotInteraction", "ConnectedAIAppInteraction")
| extend EventId = tostring(RawEventData.Id),
         K = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentId), tostring(RawEventData.AgentId)),
         P = iff(ActionType == "InvokeAgent", tostring(RawEventData.PlatformTargetAgentId), tostring(RawEventData.PlatformAgentId)),
         B = iff(ActionType == "InvokeAgent", tostring(RawEventData.TargetAgentBlueprintID), tostring(RawEventData.AgentBlueprintId))
| where isnotempty(EventId) and isnotempty(AccountObjectId)
| project InteractionTime = Timestamp, UserId = AccountObjectId, EventId, K, P, B, RawEventData;
let interactionsDirect = union
    (interactions | where isnotempty(K) | join kind=inner agentKeys on $left.K == $right.Key),
    (interactions | where isnotempty(P) | join kind=inner agentKeys on $left.P == $right.Key);
let interactionsByAgent = union
    interactionsDirect,
    (interactions | join kind=leftanti interactionsDirect on EventId | where isnotempty(B) | join kind=inner blueprintKeys on $left.B == $right.Key)
| summarize arg_max(InteractionTime, UserId, RawEventData) by AgentId, EventId;
let dlp = CloudAppEvents
| where Timestamp > ago(window) and ActionType =~ "DLPRuleMatch" and tostring(RawEventData.Workload) == "ExtendedApplications"
| extend DlpId = tostring(RawEventData.Id), UserId = tostring(RawEventData.UserKey), User = tostring(RawEventData.UserId), Location = tostring(RawEventData.Location),
         File = tostring(RawEventData.ItemMetadata.Name), FilePath = tostring(RawEventData.ItemMetadata.Path), Labels = RawEventData.ItemMetadata.SensitivityLabelIds,
         Enforcement = tostring(RawEventData.RemediationDetails.RemediationActivity), Policies = RawEventData.PolicyDetails
| project DlpTime = Timestamp, DlpId, UserId, User, Location, File, FilePath, Labels, Enforcement, Policies;
let dlpByAgent = dlp
| join kind=inner (interactionsByAgent | project AgentId, UserId, InteractionTime) on UserId
| extend Gap = abs(datetime_diff("second", DlpTime, InteractionTime))
| where Gap <= correlation / 1s
| summarize arg_min(Gap, AgentId) by DlpId, DlpTime, User, Location, File, FilePath, Labels = tostring(Labels), Enforcement, Policies = tostring(Policies)
| extend PolicyList = parse_json(Policies)
| mv-apply pol = PolicyList on (
    mv-expand rule = pol.Rules
    | summarize PolicyNames = make_set(tostring(pol.PolicyName)), RuleNames = make_set(tostring(rule.RuleName)), RuleActions = make_set(rule.Actions), Severities = make_set(tostring(rule.Severity))
  )
| summarize DlpMatches = dcount(DlpId), Blocked = dcountif(DlpId, Enforcement contains "block"), Users = make_set(User, 10), UserCount = dcount(User),
            Policies = make_set(PolicyNames), Rules = make_set(RuleNames), Actions = make_set(RuleActions), Severities = make_set(Severities), Enforcements = make_set_if(Enforcement, isnotempty(Enforcement)),
            Files = make_set_if(File, isnotempty(File), 15), LabelledFiles = dcountif(FilePath, Labels != "[]" and isnotempty(Labels)), Locations = make_set(Location),
            FirstMatch = min(DlpTime), LastMatch = max(DlpTime)
    by AgentId;
// External reach: declared endpoints, executed web search tools, and web resources recorded on interactions
let declaredReach = agents
| extend Endpoints = array_concat(coalesce(DeclaredTools, dynamic([])), coalesce(McpServers, dynamic([])))
| mv-expand e = Endpoints
| extend Host = tostring(parse_url(tostring(e.endpoint)).Host)
| where isnotempty(Host) and not(isMicrosoft(Host))
| project AgentId, Reach = strcat("Declared endpoint: ", Host);
let searchReach = CloudAppEvents
| where Timestamp > ago(window) and ActionType in ("ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer")
| extend K = tostring(RawEventData.AgentId), P = tostring(RawEventData.PlatformAgentId), Tool = tostring(RawEventData.ToolName), ToolType = tostring(RawEventData.ToolType)
| where ToolType == "Knowledge" and Tool matches regex "(?i)bing|web|internet|public"
| extend Keys = pack_array(K, P)
| mv-expand Key = Keys to typeof(string)
| where isnotempty(Key)
| join kind=inner agentKeys on Key
| project AgentId, Reach = strcat("Web search tool: ", Tool);
let resourceReach = interactionsByAgent
| mv-expand res = RawEventData.CopilotEventData.AccessedResources
| extend Host = tostring(parse_url(tostring(res.SiteUrl)).Host), ResType = tostring(res.Type)
| where ResType == "WebSearchQuery" or (isnotempty(Host) and not(isMicrosoft(Host)))
| project AgentId, Reach = iff(ResType == "WebSearchQuery", "Web search query", strcat("Accessed: ", Host));
let reach = union declaredReach, searchReach, resourceReach
| summarize ExternalReach = make_set(Reach, 25), ExternalReachCount = dcount(Reach) by AgentId;
dlpByAgent
| join kind=inner agents on AgentId
| join kind=leftouter reach on AgentId
| extend ExternalReachCount = coalesce(ExternalReachCount, 0)
| extend Finding = case(ExternalReachCount > 0 and Blocked < DlpMatches, "Sensitive data matched, not always blocked, agent has external reach",
                        ExternalReachCount > 0, "Sensitive data matched and blocked, agent has external reach",
                        "Sensitive data matched, no external reach observed")
| project Finding, Agent = Name, Platform, PublishedStatus, DlpMatches, Blocked, UserCount, Users, Policies, Rules, Actions, Severities, Enforcements, Files, LabelledFiles, Locations,
          ExternalReachCount, ExternalReach, FirstMatch, LastMatch, Owners, AgentId
| order by ExternalReachCount desc, DlpMatches desc
'@ },
    [pscustomobject]@{ Category = 'Network'; Name = 'Agentic traffic blocked'
                       Description = 'Agentic traffic denied, redirected, or flagged as a threat by Global Secure Access, one row per transaction, with the policy that acted and the prompt or MCP call involved'
                       Query = @'
// Source: NetworkAccessTraffic and NetworkAccessGenerativeAIInsights, Log Analytics tables reached through the workspace connected to the Defender portal. They are not listed in the Advanced Hunting schema pane.
// Each table is read through a fuzzy union with a typed empty fallback, so the query returns no rows instead of failing where a table or a newer column is absent.
let window = 30d;
let trafficSchema = datatable(TimeGenerated:datetime, TransactionId:string, ConnectionId:string, DeviceId:string, UserPrincipalName:string, Action:string, AgentVersion:string,
    AIAgentId:string, AIAgentName:string, IsAgentic:bool, IsTokenAgentic:bool, AIDetectionConfidence:int, AIDetectionEvidence:string, InitiatingProcessName:string, ProcessArgs:string,
    DestinationFqdn:string, DestinationUrl:string, DestinationWebCategories:string, CloudAppName:string, CloudAppCategory:string, CloudAppRiskScore:int, HttpMethod:string, ResponseCode:int,
    FilteringProfileName:string, PolicyName:string, RuleName:string, ThreatType:string, VendorNames:string,
    AgentPlatform:string, AgenticSessionId:string, McpPrimitiveName:string, PolicyType:string)[];
let insightSchema = datatable(TimeGenerated:datetime, TransactionId:string, Action:string, Activity:string, SubActivity:string, Content:string, LlmModel:string,
    McpClientName:string, McpServerName:string, McpPrimitiveNames:string, ErrorCode:string, ErrorMessage:string)[];
let traffic = union isfuzzy=true trafficSchema, (NetworkAccessTraffic | where TimeGenerated > ago(window));
let insights = union isfuzzy=true insightSchema, (NetworkAccessGenerativeAIInsights | where TimeGenerated > ago(window))
| project TransactionId, GenAiAction = Action, Activity, SubActivity, Content = substring(Content, 0, 500), LlmModel, McpClientName, McpServerName,
          McpPrimitiveNames, McpErrorCode = ErrorCode, McpErrorMessage = ErrorMessage;
traffic
| where IsAgentic == true or IsTokenAgentic == true or isnotempty(AIAgentId) or isnotempty(AgentPlatform)
| join kind=leftouter insights on TransactionId
| where Action in~ ("Denied", "Redirect") or GenAiAction =~ "block" or isnotempty(ThreatType)
| extend Outcome = case(Action =~ "Denied", "Denied", Action =~ "Redirect", "Redirected", GenAiAction =~ "block", "Prompt or MCP call blocked", "Threat flagged")
| project TimeGenerated, Outcome, PolicyType, PolicyName, RuleName, FilteringProfileName, ThreatType, VendorNames,
          Agent = AIAgentName, AgentPlatform, AgentVersion, IsTokenAgentic, User = UserPrincipalName, DeviceId, InitiatingProcessName, ProcessArgs = substring(ProcessArgs, 0, 200),
          DestinationFqdn, DestinationUrl, CloudAppName, CloudAppCategory, CloudAppRiskScore, DestinationWebCategories, HttpMethod, ResponseCode,
          McpPrimitiveName = coalesce(McpPrimitiveName, McpPrimitiveNames), McpServerName, McpClientName, McpErrorCode, McpErrorMessage, LlmModel, Activity, SubActivity, Content,
          AIDetectionConfidence, AIDetectionEvidence, AgenticSessionId, TransactionId, ConnectionId, AIAgentId
| order by TimeGenerated desc
'@ }
)

# Hunting results as a table the results grid can show: one text column per field, in the order the query returns them, with
# objects and lists written as compact JSON. Rows are what the hunting API returns (dictionaries) or any objects.
function ConvertTo-HuntingTable {
    param([string[]]$Columns, [object[]]$Rows)
    $table = New-Object System.Data.DataTable
    $names = @($Columns | Where-Object { $_ })
    if (-not $names.Count) { $names = @(foreach ($r in @($Rows | Select-Object -First 1)) { if ($r -is [Collections.IDictionary]) { $r.Keys } else { $r.PSObject.Properties.Name } }) }
    foreach ($c in $names) { [void]$table.Columns.Add([string]$c, [string]) }
    foreach ($r in @($Rows)) {
        $dr = $table.NewRow()
        foreach ($c in $names) {
            $v = if ($r -is [Collections.IDictionary]) { $r[$c] } else { $r.$c }
            $dr[[string]$c] = if ($null -eq $v) { '' } elseif ($v -is [string] -or $v -is [ValueType]) { [string]$v } else { $v | ConvertTo-Json -Compress -Depth 6 }
        }
        [void]$table.Rows.Add($dr)
    }
    , $table
}

# Run one hunting query and keep the column order the service reports.
function Invoke-HuntingRun {
    param([string]$Query)
    $resp = Invoke-Graph -Method POST -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery' -Body (@{ Query = $Query } | ConvertTo-Json) -ContentType 'application/json'
    $cols = @($resp.schema | ForEach-Object { [string]$_.name })
    $rows = @($resp.results)
    [pscustomobject]@{ Columns = $cols; Rows = $rows; Table = (ConvertTo-HuntingTable -Columns $cols -Rows $rows) }
}

$HuntingXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Hunting" Width="1280" Height="760" ShowInTaskbar="False" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="Hunting"/>
        <TextBlock Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap" Text="Built-in queries from the Agent365-Hunting library. Pick one, change it if you like, and run it against Microsoft Defender Advanced Hunting, which keeps about 30 days."/>
      </StackPanel>
    </Border>
    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions><ColumnDefinition Width="290"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,1,0">
        <ListBox x:Name="HuList" BorderThickness="0" Background="Transparent" ScrollViewer.HorizontalScrollBarVisibility="Disabled" HorizontalContentAlignment="Stretch">
          <ListBox.GroupStyle>
            <GroupStyle>
              <GroupStyle.HeaderTemplate>
                <DataTemplate><TextBlock Text="{Binding Name}" FontWeight="SemiBold" Foreground="#6B7280" Margin="10,12,0,4"/></DataTemplate>
              </GroupStyle.HeaderTemplate>
            </GroupStyle>
          </ListBox.GroupStyle>
          <ListBox.ItemTemplate>
            <DataTemplate><TextBlock Text="{Binding Name}" Foreground="#1F2937" TextWrapping="Wrap" Margin="8,5"/></DataTemplate>
          </ListBox.ItemTemplate>
        </ListBox>
      </Border>
      <Grid Grid.Column="1">
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="210"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
        <StackPanel Margin="16,12,16,8">
          <TextBlock x:Name="HuTitle" FontSize="16" FontWeight="SemiBold" Foreground="#1F2937" Text="Pick a query"/>
          <TextBlock x:Name="HuDesc" Foreground="#4B5563" TextWrapping="Wrap" Margin="0,2,0,0"/>
        </StackPanel>
        <TextBox x:Name="HuQuery" Grid.Row="1" Margin="16,0,16,0" Padding="8" FontFamily="Consolas" FontSize="12" AcceptsReturn="True" AcceptsTab="True" TextWrapping="NoWrap"
                 VerticalContentAlignment="Top" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" ToolTip="The query that runs. Edit it before you run it if you like; Reset puts the built-in text back."/>
        <DockPanel Grid.Row="2" Margin="16,10,16,10">
          <Button x:Name="BtnHuExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" ToolTip="Save the results as CSV or JSON."/>
          <Button x:Name="BtnHuOpen" Content="Copy and open Defender" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" ToolTip="Copy the query and open Advanced hunting in the Microsoft Defender portal, to paste it there."/>
          <Button x:Name="BtnHuReset" Content="Reset" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="10,0,0,0" ToolTip="Put the built-in text of the query back."/>
          <Button x:Name="BtnHuRun" Content="Run" DockPanel.Dock="Right" Style="{DynamicResource BtnAccent}" MinWidth="90" Margin="10,0,0,0"/>
          <TextBlock x:Name="HuNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
        </DockPanel>
        <Border Grid.Row="3" Background="White" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
          <DataGrid x:Name="HuGrid" AutoGenerateColumns="True" IsReadOnly="True" HeadersVisibility="Column" GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#F0F1F3"
                    BorderThickness="0" Background="White" RowHeaderWidth="0" CanUserAddRows="False" MaxColumnWidth="380" EnableColumnVirtualization="True"/>
        </Border>
      </Grid>
    </Grid>
  </Grid>
</Window>
'@

# Show the selected built-in query; its results go until it runs again.
function Select-HuntingQuery {
    param([System.Windows.Window]$Window)
    $q = $Window.FindName('HuList').SelectedItem
    if (-not $q) { return }
    $Window.FindName('HuTitle').Text = $q.Name
    $Window.FindName('HuDesc').Text = $q.Description
    $Window.FindName('HuQuery').Text = $q.Query
    $Window.FindName('HuGrid').ItemsSource = $null
    $Window.FindName('HuNote').Text = 'Press Run to read the results.'
    $Window.Tag = $null
}

function Invoke-HuntingWindowRun {
    param([System.Windows.Window]$Window)
    $note = $Window.FindName('HuNote'); $btn = $Window.FindName('BtnHuRun'); $grid = $Window.FindName('HuGrid')
    $kql = [string]$Window.FindName('HuQuery').Text
    if (-not $kql.Trim()) { $note.Text = 'Pick a query, or write one, first.'; return }
    $btn.IsEnabled = $false
    $note.Text = 'Running the query in Defender Advanced Hunting...'
    $Window.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background)
    try {
        if (-not (Test-GraphScope 'ThreatHunting.Read.All')) { Request-GraphScope 'ThreatHunting.Read.All' }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $res = Invoke-HuntingRun -Query $kql
        $Window.Tag = $res
        $grid.ItemsSource = $res.Table.DefaultView
        $note.Text = if ($res.Rows.Count) { '{0} row(s), {1} column(s), in {2:N0} s.' -f $res.Rows.Count, $res.Columns.Count, $sw.Elapsed.TotalSeconds } else { 'The query ran and returned nothing.' }
    } catch {
        $grid.ItemsSource = $null
        $note.Text = 'The query failed: ' + $_.Exception.Message
    } finally { $btn.IsEnabled = $true }
}

function New-HuntingWindow {
    param([System.Windows.Window]$Owner)
    $d = [Windows.Markup.XamlReader]::Parse($HuntingXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:huWindow = $d
    $view = [Windows.Data.CollectionViewSource]::GetDefaultView(@($script:HuntingQueries))
    $view.GroupDescriptions.Add((New-Object Windows.Data.PropertyGroupDescription 'Category'))
    $list = $d.FindName('HuList')
    $list.ItemsSource = $view
    $list.Add_SelectionChanged({ Select-HuntingQuery -Window $script:huWindow })
    $d.FindName('BtnHuRun').Add_Click({ Invoke-HuntingWindowRun -Window $script:huWindow })
    $d.FindName('BtnHuReset').Add_Click({ $q = $script:huWindow.FindName('HuList').SelectedItem; if ($q) { $script:huWindow.FindName('HuQuery').Text = $q.Query } })
    $d.FindName('BtnHuOpen').Add_Click({
        $kql = [string]$script:huWindow.FindName('HuQuery').Text
        if ($kql.Trim()) { [Windows.Clipboard]::SetText($kql) }
        $tenant = [string](Get-MgContext).TenantId
        Start-Process ('https://security.microsoft.com/v2/advanced-hunting' + $(if ($tenant) { "?tid=$tenant" } else { '' }))
        $script:huWindow.FindName('HuNote').Text = 'The query is on the clipboard: paste it into the query editor in Defender.'
    })
    $d.FindName('BtnHuExport').Add_Click({
        $res = $script:huWindow.Tag
        if (-not $res -or -not $res.Rows.Count) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'
        $dlg.FileName = (([string]$script:huWindow.FindName('HuTitle').Text).ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-') + '.csv'
        if (-not $dlg.ShowDialog()) { return }
        # JSON keeps the nested values of the hunting rows; CSV takes the flat table.
        $rows = if ($dlg.FileName -match '\.json$') { $res.Rows } else { foreach ($dr in $res.Table.Rows) { $o = [ordered]@{}; foreach ($c in $res.Columns) { $o[$c] = $dr[$c] }; [pscustomobject]$o } }
        Export-Rows -Rows $rows -Path $dlg.FileName -Depth 8
    })
    $d
}

$PurviewAuditXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Purview audit" Width="1280" Height="760" ShowInTaskbar="False" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="Wrap" TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Padding" Value="0,6"/></Style>
    <Style x:Key="Grid" TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#F0F1F3"/><Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Background" Value="White"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
    </Style>
    <Style x:Key="RiskText" TargetType="TextBlock">
      <Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#6B7280"/><Setter Property="VerticalAlignment" Value="Top"/><Setter Property="Padding" Value="0,6"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Risk}" Value="High"><Setter Property="Foreground" Value="#B91C1C"/></DataTrigger>
        <DataTrigger Binding="{Binding Risk}" Value="Medium"><Setter Property="Foreground" Value="#B45309"/></DataTrigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="260"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Background="White" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1" Padding="24,14">
      <StackPanel>
        <TextBlock FontSize="20" FontWeight="SemiBold" Foreground="#1F2937" Text="AI activity in the Purview audit log"/>
        <TextBlock x:Name="PaSummary" Foreground="#4B5563" Margin="0,2,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </Border>
    <Border Grid.Row="1" Padding="16,10" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,0,0,1">
      <DockPanel>
        <Button x:Name="BtnPaExport" Content="Export" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Save the events of the agents shown as CSV or JSON."/>
        <Button x:Name="BtnPaLoad" Content="Read audit log" DockPanel.Dock="Right" Style="{DynamicResource Btn}" Margin="12,0,0,0" ToolTip="Search the Purview audit log for the period chosen. A search takes a few minutes."/>
        <TextBox x:Name="PaSearch" DockPanel.Dock="Right" Width="180" Height="30" Margin="12,0,0,0" VerticalContentAlignment="Center" ToolTip="Show only agents whose name or signals contain this text."/>
        <CheckBox x:Name="PaRiskyOnly" Content="Risky only" DockPanel.Dock="Right" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="Count only events with a risk signal."/>
        <ComboBox x:Name="PaDaysBox" DockPanel.Dock="Right" SelectedIndex="1" Width="120" VerticalAlignment="Center" Margin="12,0,0,0" ToolTip="The period to search. Longer periods take longer.">
          <ComboBoxItem Content="Last day" Tag="1"/><ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
        </ComboBox>
        <TextBlock x:Name="PaNote" TextWrapping="Wrap" VerticalAlignment="Center" Foreground="#4B5563"/>
      </DockPanel>
    </Border>
    <DataGrid x:Name="PaGrid" Grid.Row="2" Style="{StaticResource Grid}">
      <DataGrid.Columns>
        <DataGridTextColumn Header="Agent" Binding="{Binding Agent}" Width="1.5*" ElementStyle="{StaticResource Wrap}"/>
        <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="80" ElementStyle="{StaticResource RiskText}"/>
        <DataGridTextColumn Header="Interactions" Binding="{Binding Interactions}" Width="95"/>
        <DataGridTextColumn Header="Users" Binding="{Binding Users}" Width="60"/>
        <DataGridTextColumn Header="High" Binding="{Binding High}" Width="55"/>
        <DataGridTextColumn Header="Medium" Binding="{Binding Medium}" Width="74"/>
        <DataGridTextColumn Header="Last activity" Binding="{Binding LastActivity, StringFormat=yyyy-MM-dd HH:mm}" Width="140"/>
        <DataGridTextColumn Header="Top signals" Binding="{Binding TopSignals}" Width="2.5*" ElementStyle="{StaticResource Wrap}"/>
      </DataGrid.Columns>
    </DataGrid>
    <Border Grid.Row="3" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0">
      <DataGrid x:Name="PaEvents" Style="{StaticResource Grid}">
        <DataGrid.Columns>
          <DataGridTextColumn Header="Time" Binding="{Binding Time, StringFormat=yyyy-MM-dd HH:mm}" Width="140"/>
          <DataGridTextColumn Header="User" Binding="{Binding User}" Width="1.2*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="App" Binding="{Binding App}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Event" Binding="{Binding Kind}" Width="1*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Risk" Binding="{Binding Risk}" Width="70" ElementStyle="{StaticResource RiskText}"/>
          <DataGridTextColumn Header="What happened" Binding="{Binding Summary}" Width="2.5*" ElementStyle="{StaticResource Wrap}"/>
          <DataGridTextColumn Header="Signals" Binding="{Binding Signals}" Width="1.5*" ElementStyle="{StaticResource Wrap}"/>
        </DataGrid.Columns>
      </DataGrid>
    </Border>
    <Border Grid.Row="4" Background="#F9FAFB" BorderBrush="#E5E7EB" BorderThickness="0,1,0,0" Padding="16,8">
      <TextBlock TextWrapping="Wrap" Foreground="#6B7280" Text="Events come from the Purview audit log (the source of DSPM's AI activity view); a search takes a few minutes and needs the AuditLogsQuery.Read.All permission and a Purview audit role. Risk comes from the audit signals, not from Insider Risk Management. The events of the selected agent are listed below, newest first."/>
    </Border>
  </Grid>
</Window>
'@

# Fill the page from the audit records already read, or search the audit log first (-Load). The period, risky-only and the
# search only change what is shown, within the period that was searched.
function Update-PurviewAuditWindow {
    param([System.Windows.Window]$Window, [switch]$Load)
    $note = $Window.FindName('PaNote'); $grid = $Window.FindName('PaGrid'); $btn = $Window.FindName('BtnPaLoad'); $summary = $Window.FindName('PaSummary')
    $days = [int]$Window.FindName('PaDaysBox').SelectedItem.Tag
    if ($Load) {
        try {
            $btn.IsEnabled = $false
            $pump = New-UiPump -Note $note -Dispatcher $Window.Dispatcher
            if (-not (Test-GraphScope 'AuditLogsQuery.Read.All')) { & $pump 'Granting audit log read access: finish the sign-in window...'; Request-GraphScope 'AuditLogsQuery.Read.All' }
            & $pump ("Searching the Purview audit log for the last {0} day(s). This takes a few minutes..." -f $days)
            $info = if ($script:ctx -and $script:ctx.InfoTable) { $script:ctx.InfoTable } else { Get-AgentInfoTable }
            $null = Get-AiActivityData -Days $days -InfoTable $info -Packages $script:paState.Packages -OnWait $pump -Refresh
        } catch {
            $note.Text = 'Could not read the audit log: ' + $_.Exception.Message + ' (needs the AuditLogsQuery.Read.All permission and a Purview audit role).'
            return
        } finally { $btn.IsEnabled = $true }
    }
    $cache = $script:AiActivityCache
    if (-not $cache) {
        $grid.ItemsSource = @(); $Window.FindName('PaEvents').ItemsSource = @(); $summary.Text = ''
        $note.Text = 'Not read yet. Choose a period and press Read audit log; a search takes a few minutes.'
        return
    }
    $acts = @(Select-PurviewAuditActivities -Activities $cache.Activities -Days $days -OnlyIds $script:paState.OnlyIds -RiskyOnly:([bool]$Window.FindName('PaRiskyOnly').IsChecked))
    $sum = @(Get-AiActivitySummary -Activities $acts -NameById $cache.Names)
    $text = [string]$Window.FindName('PaSearch').Text
    $shown = @(if ($text) { $sum | Where-Object { ("$($_.Agent) $($_.TopSignals)").IndexOf($text, [StringComparison]::OrdinalIgnoreCase) -ge 0 } } else { $sum })
    $grid.ItemsSource = $shown
    $Window.Tag = @{ Activities = $acts }
    $scope = if (@($script:paState.OnlyIds).Count) { "the $(@($script:paState.OnlyIds).Count) ticked agent(s)" } else { 'all agents' }
    $summary.Text = ("Last {0} days, {1}: {2} agent(s) with AI activity, {3} with a high-risk signal and {4} with a medium one. {5} event(s) belong to an agent outside the catalog and are not listed." -f
        [Math]::Min($days, $cache.Days), $scope, $sum.Count, @($sum | Where-Object { $_.Risk -eq 'High' }).Count, @($sum | Where-Object { $_.Risk -eq 'Medium' }).Count, $cache.Unmapped)
    $note.Text = if ($days -gt $cache.Days) { "The audit log was searched for the last $($cache.Days) day(s). Press Read audit log to search $days." }
                 else { "Searched at {0:HH:mm} for the last {1} day(s). Select an agent for its events." -f $cache.At, $cache.Days }
    if ($shown.Count) { $grid.SelectedIndex = 0 }
    Update-PurviewAuditEvents -Window $Window
}

# The activity rows of one period, for chosen agents, risky only if asked.
function Select-PurviewAuditActivities {
    param([object[]]$Activities, [int]$Days = 7, [string[]]$OnlyIds, [switch]$RiskyOnly)
    $since = (Get-Date).AddDays(-$Days)
    $only = @($OnlyIds | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    @($Activities | Where-Object { $_.TitleId -and $_.Time -ge $since -and (-not $only.Count -or $only -contains ([string]$_.TitleId).ToLowerInvariant()) -and (-not $RiskyOnly -or $_.Risk -ne 'None') })
}

function Update-PurviewAuditEvents {
    param([System.Windows.Window]$Window)
    $item = $Window.FindName('PaGrid').SelectedItem
    $acts = if ($Window.Tag) { @($Window.Tag.Activities) } else { @() }
    $Window.FindName('PaEvents').ItemsSource = @(if ($item) { $acts | Where-Object { $_.TitleId -eq $item.TitleId } | Sort-Object Time -Descending | Select-Object -First 500 })
}

function New-PurviewAuditWindow {
    param([System.Windows.Window]$Owner, [object[]]$Packages, [string[]]$OnlyIds)
    $d = [Windows.Markup.XamlReader]::Parse($PurviewAuditXaml)
    if ($Owner) { $d.Owner = $Owner; $d.Resources.MergedDictionaries.Add($Owner.Resources) }
    $script:paWindow = $d
    $script:paState = @{ Packages = @($Packages); OnlyIds = @($OnlyIds | Where-Object { $_ }) }
    $d.FindName('BtnPaLoad').Add_Click({ Update-PurviewAuditWindow -Window $script:paWindow -Load })
    $d.FindName('PaDaysBox').Add_SelectionChanged({ Update-PurviewAuditWindow -Window $script:paWindow })
    $d.FindName('PaRiskyOnly').Add_Click({ Update-PurviewAuditWindow -Window $script:paWindow })
    Register-TypingPause $d.FindName('PaSearch') { Update-PurviewAuditWindow -Window $script:paWindow }
    $d.FindName('PaGrid').Add_SelectionChanged({ Update-PurviewAuditEvents -Window $script:paWindow })
    $d.FindName('BtnPaExport').Add_Click({
        $shown = @($script:paWindow.FindName('PaGrid').ItemsSource | ForEach-Object { $_.TitleId })
        $acts = @(if ($script:paWindow.Tag) { $script:paWindow.Tag.Activities | Where-Object { $shown -contains $_.TitleId } })
        if ($acts.Count -eq 0) { return }
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'purview-ai-activity.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($acts | Select-Object Time, Agent, User, App, Kind, Risk, Summary, Signals, Detail, Tools, Files, Web, Model, Conversation, RecordId)
        Export-Rows -Rows $out -Path $dlg.FileName -Depth 4
    })
    $d
}

# Respond from an alert: act on the agent it names, with the console's own actions and confirmations.
function Invoke-AlertResponse {
    param([ValidateSet('block', 'compromise', 'revoke', 'mcp', 'show')][string]$Action)
    $item = $script:aaWindow.FindName('AaGrid').SelectedItem
    if (-not $item -or -not $script:ctx) { return }
    $row = if ($item.AgentId) { $script:ctx.RowById[[string]$item.AgentId] } else { $null }
    if (-not $row) { [void][Windows.MessageBox]::Show("$($item.Agent) is not in the agent catalog the console has loaded, so it cannot be acted on here.", 'Respond', 'OK', 'Information'); return }
    switch ($Action) {
        'block'      { if ($row.IsBlocked) { [void][Windows.MessageBox]::Show("$($row.Name) is already blocked.", 'Respond', 'OK', 'Information') } else { & $script:ctx.Apply 'Block' @($row) } }
        'compromise' { & $script:ctx.ConfirmCompromised @($row) }
        'revoke'     { & $script:ctx.RevokeSessions @($row) }
        'mcp'        { Show-ShellPage 'tools'; $script:mcWindow.FindName('McSearch').Text = $row.Name }
        'show'       { Show-ShellPage 'agents'; $script:ui.Search.Text = $row.Name }
    }
}

# ---------------------------------------------------------------------------------------------
# Console shell: navigation on the left grouped like the Agent 365 portal, one page at a time on the right. All agents is the
# console's own grid and Home is drawn here; every other page is the content of one of the feature windows above, moved into the
# shell. The window object stays alive unseen, so its named elements, its Tag (the data it read) and its update functions work
# unchanged. A page reads its data the first time it opens. When the agents ticked on All agents have changed, a page that read
# data for every agent filters it again, and any other page reads again.
# ---------------------------------------------------------------------------------------------

# The agents ticked on All agents (catalog ids), and every catalog package, as the pages read them.
function Get-ShellTicked { @($script:ctx.Rows | Where-Object { $_.Checked } | ForEach-Object { $_.Id }) }
function Get-ShellPackages { @($script:ctx.Rows | ForEach-Object { $_.Package }) }

# Move a feature window's content into the shell. The window keeps its names, its data and its handlers; only its content moves.
function Mount-ShellPage {
    param([string]$Key, [System.Windows.Window]$Window)
    $content = $Window.Content
    $Window.Content = $null
    $content.Visibility = 'Collapsed'
    [void]$script:w.FindName('PageHost').Children.Add($content)
    $script:shell.Pages[$Key].Element = $content
    $script:shell.Pages[$Key].Window = $Window
}

# The pages. Create builds a page the first time it opens; Load reads its data ($Reload is false when only the ticked agents
# changed and the page can filter what it already holds). Scoped pages follow the agents ticked on All agents.
function Initialize-Shell {
    $script:shell = @{ Current = 'agents'; Navigating = $false; Pages = [ordered]@{} }
    $page = { param($Key, $Nav, $Element, $Create, $Load, $Scoped = $false, $FilterOnly = $false, $Always = $false)
        $script:shell.Pages[$Key] = @{ Nav = $script:w.FindName($Nav); Element = $Element; Window = $null; Create = $Create; Load = $Load
                                       Scoped = $Scoped; FilterOnly = $FilterOnly; Always = $Always; Loaded = $false; Scope = $null } }
    & $page 'home' 'NavHome' $script:w.FindName('PageHome') $null { Update-ShellHome } -Always $true
    & $page 'agents' 'NavAgents' $script:w.FindName('PageAgents') $null $null
    & $page 'shadow' 'NavShadow' $null { Mount-ShellPage 'shadow' (New-EndpointAiWindow) } { Update-EndpointAiWindow -Window $script:epWindow -Load }
    & $page 'tools' 'NavTools' $null { Mount-ShellPage 'tools' (New-McpAccessWindow -Packages @(Get-ShellPackages)) } {
        param($Reload)
        $script:mcpState.Packages = @(Get-ShellPackages); $script:mcpState.OnlyIds = @(Get-ShellTicked); Update-McpAccessWindow -Window $script:mcWindow -Load:($Reload -or -not $script:mcWindow.Tag) } -Scoped $true -FilterOnly $true
    & $page 'users' 'NavUsers' $null { Mount-ShellPage 'users' (New-AgentUsersWindow -Packages @(Get-ShellPackages)) } {
        param($Reload)
        $script:auState.Packages = @(Get-ShellPackages); $script:auState.OnlyIds = @(Get-ShellTicked); Update-AgentUsersWindow -Window $script:auWindow -Load:($Reload -or -not $script:auWindow.Tag) } -Scoped $true -FilterOnly $true
    & $page 'alerts' 'NavAlerts' $null { Mount-ShellPage 'alerts' (New-AgentAlertsWindow -Packages @(Get-ShellPackages)) } {
        param($Reload)
        $script:aaState.Packages = @(Get-ShellPackages); $script:aaState.OnlyIds = @(Get-ShellTicked); Update-AgentAlertsWindow -Window $script:aaWindow -Load:$Reload } -Scoped $true -FilterOnly $true
    & $page 'hunting' 'NavHunting' $null { Mount-ShellPage 'hunting' (New-HuntingWindow) } $null
    & $page 'purview' 'NavPurview' $null { Mount-ShellPage 'purview' (New-PurviewAuditWindow -Packages @(Get-ShellPackages)) } {
        $script:paState.Packages = @(Get-ShellPackages); $script:paState.OnlyIds = @(Get-ShellTicked); Update-PurviewAuditWindow -Window $script:paWindow } -Scoped $true -FilterOnly $true
    & $page 'hits' 'NavHits' $null { Mount-ShellPage 'hits' (New-PolicyHitsWindow -Packages @(Get-ShellPackages)) } {
        param($Reload)
        $script:phState.Packages = @(Get-ShellPackages); $script:phState.OnlyIds = @(Get-ShellTicked); Update-PolicyHitsWindow -Window $script:phWindow -Load:($Reload -or -not $script:phWindow.Tag) } -Scoped $true -FilterOnly $true
    & $page 'ca' 'NavCa' $null { Mount-ShellPage 'ca' (New-CaCheckWindow) } {
        $script:caState = @{ Packages = @(Get-ShellPackages); OnlyIds = @(Get-ShellTicked) }; Update-CaCheckWindow -Window $script:caWindow -Load } -Scoped $true

    foreach ($p in $script:shell.Pages.Values) {
        if ($p.Nav) { $p.Nav.Add_Checked({ param($s, $e) if (-not $script:shell.Navigating) { Show-ShellPage ([string]$s.Tag) } }) }
    }
    foreach ($g in 'NavAgentsGroup', 'NavSecurityGroup') {
        $script:w.FindName($g).Add_Click({ param($s, $e)
            $kids = $script:w.FindName([string]$s.Tag)
            $open = $kids.Visibility -ne 'Visible'
            $kids.Visibility = if ($open) { 'Visible' } else { 'Collapsed' }
            $chevron = $script:w.FindName((([string]$s.Tag) -replace 'Kids$', 'Chevron'))
            $chevron.Text = [string][char]$(if ($open) { 0xE70E } else { 0xE70D })
        })
    }
    $homePage = $script:w.FindName('PageHome')
    foreach ($card in @($homePage.Content.Children | Where-Object { $_ -is [Windows.Controls.WrapPanel] } | ForEach-Object { $_.Children })) {
        $card.Add_Click({ param($s, $e) Invoke-ShellCard ([string]$s.Tag) })
    }
}

# Show one page: build it the first time, then read its data when it has none yet, when it always reads (Home), or when the
# ticked agents have changed since it last read.
function Show-ShellPage {
    param([string]$Key)
    $p = $script:shell.Pages[$Key]
    if (-not $p) { return }
    if (-not $p.Element -and $p.Create) { & $p.Create }
    foreach ($q in $script:shell.Pages.Values) { if ($q.Element) { $q.Element.Visibility = if ($q -eq $p) { 'Visible' } else { 'Collapsed' } } }
    if ($p.Nav -and -not $p.Nav.IsChecked) { $script:shell.Navigating = $true; $p.Nav.IsChecked = $true; $script:shell.Navigating = $false }
    $script:shell.Current = $Key
    if (-not $p.Load) { return }
    $scope = (@(Get-ShellTicked) | Sort-Object) -join ','
    if ($p.Loaded -and -not $p.Always -and -not ($p.Scoped -and $p.Scope -ne $scope)) { return }
    $reload = -not $p.Loaded -or -not $p.FilterOnly
    $script:w.Cursor = [Windows.Input.Cursors]::Wait
    try { & $p.Load $reload } finally { $script:w.Cursor = $null }
    $p.Loaded = $true; $p.Scope = $scope
}

# After the catalog is read again, every page that read data reads it again when it next opens, and so do the filters that
# use cached hunting results.
function Reset-ShellPages {
    $script:HuntingCache = @{}
    if ($script:shell) { foreach ($p in $script:shell.Pages.Values) { if ($p.Load -and -not $p.Always) { $p.Loaded = $false } } }
}

# A Home card opens its page, set up for what the card counts.
function Invoke-ShellCard {
    param([string]$Target)
    Show-ShellPage ($Target -split ':')[0]
    switch ($Target) {
        'agents'           { $script:ui.FltAll.IsChecked = $true; & $script:ctx.Refilter }
        'agents:blocked'   { $script:ui.FltBlocked.IsChecked = $true; & $script:ctx.Refilter }
        'agents:owner'     { $script:ui.OwnerBox.SelectedIndex = 1 }
        'agents:indicators' { if ($script:ui.IndicatorBox.SelectedIndex -ne 1) { $script:ui.IndicatorBox.SelectedIndex = 1 } }
        'tools:unused'     { $script:mcWindow.FindName('McShowBox').SelectedIndex = 1 }
        'users:unlicensed' { $script:auWindow.FindName('AuUnlicensed').IsChecked = $true; Update-AgentUsersWindow -Window $script:auWindow }
    }
}

# Home: counts from the catalog, and from each security page once it has read its data (for the agents it covered).
function Update-ShellHome {
    $set = { param($Name, $Value, $Sub) $script:w.FindName($Name).Text = [string]$Value; $script:w.FindName("${Name}Sub").Text = $Sub }
    $rows = @($script:ctx.Rows)
    $pk = @($rows | ForEach-Object { $_.Package })
    & $set 'HomeTotal' $rows.Count ('{0} of them are Copilot agents.' -f @($pk | Where-Object { @($_.supportedHosts) -contains 'Copilot' }).Count)
    & $set 'HomeBlocked' @($rows | Where-Object { $_.IsBlocked }).Count 'Blocked in the catalog; nobody can use them.'
    & $set 'HomeNoOwner' @($pk | Where-Object { $_.type -eq 'shared' -and -not $_.ownerId }).Count 'Shared by a creator, with no owner recorded.'
    & $set 'HomeIdentity' @($pk | Where-Object { $_.agentIdentityId }).Count 'Conditional Access for agents can cover these.'
    $scopeOf = { param($State) if ($State -and @($State.OnlyIds).Count) { " For the $(@($State.OnlyIds).Count) ticked agent(s)." } else { '' } }
    if ($script:aaWindow -and $null -ne $script:aaWindow.Tag) {
        $a = @(Select-AgentAlertRows -Rows $script:aaWindow.Tag -Days 30 -OnlyIds $script:aaState.OnlyIds)
        & $set 'HomeAlerts' $a.Count (('{0} high, on {1} agent(s).' -f @($a | Where-Object { $_.Severity -eq 'High' }).Count, @($a | ForEach-Object { if ($_.AgentId) { $_.AgentId } else { $_.Agent } } | Get-Distinct).Count) + (& $scopeOf $script:aaState))
    } else { & $set 'HomeAlerts' '-' 'Not read yet. Select to open Alerts.' }
    if ($null -ne $script:ctx.RiskSignals) {
        $entries = @($rows | ForEach-Object { $script:ctx.RiskSignals[$_.Id.ToLowerInvariant()] })
        $n = { param($Mode) @($entries | Where-Object { Test-RiskSignalMatch -Entry $_ -Mode $Mode }).Count }
        $entra = if ($script:ctx.EntraNote) { 'Entra detections were not read.' } else { '{0} at risk in Entra.' -f (& $n 'entra') }
        & $set 'HomeIndicators' (& $n 'notable') ('Besides Published agent. {0} with an active threat. {1}' -f (& $n 'activeThreat'), $entra)
    } else { & $set 'HomeIndicators' '-' 'Not read yet. Select to list them on All agents.' }
    if ($script:caWindow -and $script:caWindow.Tag) {
        $c = @(Get-CaDistinctRows @($script:caWindow.Tag.Rows))
        & $set 'HomeCa' @($c | Where-Object { $_.Overall -notin 'Would block', 'Proven' }).Count (('{0}, of {1} agent(s) with an identity.' -f (Format-CaVerdictCounts $c), $c.Count) + (& $scopeOf $script:caState))
    } else { & $set 'HomeCa' '-' 'Not checked yet. Select to open Conditional Access.' }
    if ($script:mcWindow -and $script:mcWindow.Tag) {
        $s = Get-McpAccessSummary -Rows @(Select-ChosenAgentRows -Rows $script:mcWindow.Tag.Rows -OnlyIds $script:mcpState.OnlyIds) -Days 30
        & $set 'HomeMcp' $s.Unused (('Of {0} agent and server permission(s), no call in 30 days.' -f $s.Granted) + (& $scopeOf $script:mcpState))
    } else { & $set 'HomeMcp' '-' 'Not read yet. Select to open Tools.' }
    if ($script:auWindow -and $script:auWindow.Tag) {
        $s = Get-AgentUserSummary @(Select-AgentUserRows -Rows @(Select-ChosenAgentRows -Rows $script:auWindow.Tag.Rows -OnlyIds $script:auState.OnlyIds) -Days 30)
        & $set 'HomeUsers' $s.Unlicensed (('Of {0} user(s) who used an agent in 30 days.' -f $s.Users) + (& $scopeOf $script:auState))
    } else { & $set 'HomeUsers' '-' 'Not read yet. Select to open Users.' }
}

function New-ConsoleWindow {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $script:w = [Windows.Markup.XamlReader]::Parse($GuiXaml)
    $script:ui = @{}
    foreach ($n in 'Account', 'BtnNewVersion', 'CountTotal', 'CountBlocked', 'CountShown', 'BtnRefresh', 'Search', 'FltAll', 'FltActive', 'FltBlocked',
                   'AgentsOnlyBox', 'StaleBox', 'NeverSeenBox', 'RiskBox', 'SignalBox', 'BtnReset', 'OwnerBox', 'BlockedBox', 'IdentityBox', 'BtnAssign', 'BtnApplyOwner', 'BtnCompromise', 'DetailColsBox', 'BtnDetails', 'BtnAi', 'BtnRestrict', 'ScopeText', 'AccessBox', 'ToolsBox', 'PermBox', 'MatchAll', 'MatchAny', 'RiskColsBox', 'IndicatorBox',
                    'Grid', 'HeaderCheck', 'EmptyNote', 'EmptyText', 'SelectedText', 'BtnSelectVisible', 'BtnClearSel',
                   'BtnExport', 'BtnUndo', 'BtnUnblock', 'BtnBlock', 'Status') { $script:ui[$n] = $script:w.FindName($n) }

    $script:ctx = @{ Window = $script:w; RowById = @{}; Bulk = $false; Resetting = $false; Loaded = $false; OwnerMode = 'owner'; InfoTable = $null; ToolsSet = $null; PermSet = $null; AccessSet = $null; PermCache = @{}; StaleSet = $null; RiskSet = $null; OwnerSet = $null; BlockedSet = $null; Suggest = @{}; LastRun = @(); RiskSignals = $null; IndicatorSet = $null; EntraNote = '' }
    $script:ctx.Rows = New-Object 'System.Collections.ObjectModel.ObservableCollection[AgentRow]'
    $script:ctx.View = [Windows.Data.CollectionViewSource]::GetDefaultView($script:ctx.Rows)
    $script:ui.Grid.ItemsSource = $script:ctx.View

    $script:ctx.Pump = { $script:w.Dispatcher.Invoke([Action]{}, [Windows.Threading.DispatcherPriority]::Background) }
    $script:ctx.Busy = { param($msg) $script:ui.Status.Text = $msg; $script:w.Cursor = [Windows.Input.Cursors]::Wait; & $script:ctx.Pump }
    $script:ctx.Idle = { param($msg) $script:ui.Status.Text = $msg; $script:w.Cursor = $null }
    # A filter that could not run: reset its dropdown, restore the grid and say why.
    $script:ctx.FilterFailed = {
        param([string]$Box, [string]$Status, [string]$Title, [string]$Detail)
        $script:ui[$Box].SelectedIndex = 0; & $script:ctx.Refilter
        & $script:ctx.Idle $Status; [void][Windows.MessageBox]::Show($Detail, $Title, 'OK', 'Error')
    }
    # The log file a write action in the console saves to.
    $script:ctx.NewLogPath = {
        param([string]$Prefix)
        $dir = Join-Path $env:LOCALAPPDATA 'Agent365-Bulk-Actions\logs'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $script:OutFile = Join-Path $dir ('{0}-{1:yyyyMMdd-HHmmss}.csv' -f $Prefix, (Get-Date))
    }
    # Mark the rows an owner or sponsor report lists, with the suggestion for each.
    $script:ctx.ApplyOwnerReport = {
        param($Items)
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($i in $Items) {
            [void]$set.Add($i.Id)
            $row = $script:ctx.RowById[[string]$i.Id]
            if (-not $row) { continue }
            $row.OwnerNote = $i.Reason
            if ($i.State -eq 'Proposed') { $row.Suggested = "$($i.Proposed)  ($($i.Source))"; $script:ctx.Suggest[$i.Id] = $i } else { $row.Suggested = 'Needs review' }
        }
        $script:ctx.OwnerSet = $set
    }

    # Row events only schedule a summary refresh; it runs once after a burst of changes settles.
    $script:ctx.SummaryTimer = New-Object Windows.Threading.DispatcherTimer
    $script:ctx.SummaryTimer.Interval = [TimeSpan]::FromMilliseconds(80)
    $script:ctx.SummaryTimer.Add_Tick({ $script:ctx.SummaryTimer.Stop(); & $script:ctx.Summary })
    # Run a bulk change with row events muted, then refresh the summary once.
    $script:ctx.BulkChange = { param([scriptblock]$Change) $script:ctx.Bulk = $true; try { & $Change } finally { $script:ctx.Bulk = $false }; & $script:ctx.Summary }

    $script:ctx.Summary = {
        $script:ctx.SummaryTimer.Stop()
        $total = 0; $blocked = 0; $selected = 0
        $canBlock = $false; $canUnblock = $false; $canAssign = $false; $canApply = $false; $canCompromise = $false
        foreach ($r in $script:ctx.Rows) {
            $total++
            if ($r.IsBlocked) { $blocked++ }
            if (-not $r.Checked) { continue }
            $selected++
            if ($r.IsBlocked) { $canUnblock = $true } else { $canBlock = $true }
            if (-not $canAssign -and (Test-Reassignable $r.Package)) { $canAssign = $true }
            if (-not $canApply -and $script:ctx.Suggest.ContainsKey($r.Id)) { $canApply = $true }
            if (-not $canCompromise -and ($r.Package.agentIdentityId -or @($r.Package.elementTypes) -contains 'AgenticUserTemplates')) { $canCompromise = $true }
        }
        $shown = @($script:ctx.View).Count
        $script:ui.CountTotal.Text = $total
        $script:ui.CountBlocked.Text = $blocked
        $script:ui.CountShown.Text = $shown
        $script:ui.SelectedText.Text = if ($selected) { "$selected selected" } else { 'None selected' }
        $script:ui.ScopeText.Text = if ($selected) { "Pages cover the $selected ticked agent(s)" } else { 'Pages cover all agents' }
        $script:ui.BtnBlock.IsEnabled = $canBlock
        $script:ui.BtnUnblock.IsEnabled = $canUnblock
        $script:ui.BtnUndo.IsEnabled = @($script:ctx.LastRun | Where-Object { $_.Result -eq 'Done' }).Count -gt 0
        $script:ui.BtnAssign.IsEnabled = $canAssign
        $script:ui.BtnApplyOwner.IsEnabled = $canApply
        $script:ui.BtnCompromise.IsEnabled = $canCompromise
        $script:ui.BtnRestrict.IsEnabled = $selected -gt 0
        $script:ui.EmptyNote.Visibility = if ($shown -eq 0) { 'Visible' } else { 'Collapsed' }
        $script:ui.EmptyText.Text = if ($total -eq 0) { 'No agents loaded.' } else { 'No agents match the current filters.' }
    }
    $script:ctx.Filter = {
        param($o)
        if ($script:ui.FltActive.IsChecked  -and $o.IsBlocked)       { return $false }
        if ($script:ui.FltBlocked.IsChecked -and -not $o.IsBlocked)  { return $false }
        if ($script:ui.AgentsOnlyBox.IsChecked -and $o.Hosts -notmatch 'Copilot') { return $false }
        foreach ($a in $script:ctx.ColActive) { if (-not (Test-ColumnFilterMatch (Get-CellText $o $a.Prop) $a.Filter)) { return $false } }
        foreach ($s in $script:ctx.OwnerSet, $script:ctx.BlockedSet, $script:ctx.ToolsSet, $script:ctx.PermSet, $script:ctx.AccessSet) {
            if ($null -ne $s -and -not $s.Contains($o.Id)) { return $false }
        }
        $active = 0; $hits = 0
        foreach ($s in $script:ctx.StaleSet, $script:ctx.RiskSet, $script:ctx.IndicatorSet) { if ($null -ne $s) { $active++; if ($s.Contains($o.Id)) { $hits++ } } }
        if ($active) {
            if ($script:ui.MatchAny.IsChecked) { if ($hits -eq 0) { return $false } }
            elseif ($hits -ne $active) { return $false }
        }
        $q = $script:ui.Search.Text.Trim()
        if ($q -and -not (($o.Name, $o.Publisher, $o.Platform, $o.Kind, $o.ToolsText, $o.Mcp, $o.Indicators, $o.EntraRisk, $o.Id) -join ' ').ToLowerInvariant().Contains($q.ToLowerInvariant())) { return $false }
        $true
    }
    $script:ctx.View.Filter = [Predicate[object]]$script:ctx.Filter

    # Column filters (see Show-ColumnFilter): one filter per column, kept while the column is on screen.
    $script:ctx.ColFilters = @{}; $script:ctx.ColProp = @{}; $script:ctx.ColName = @{}; $script:ctx.ColButton = @{}; $script:ctx.ColActive = @()
    # Work out which filters are on and show it on the funnels: a filled blue one for a filtered column.
    $script:ctx.ColRecalc = {
        $script:ctx.ColActive = @($script:ctx.ColFilters.GetEnumerator() | Where-Object { Test-ColumnFilterActive $_.Value } |
            ForEach-Object { [pscustomobject]@{ Header = $_.Key; Prop = $script:ctx.ColProp[$_.Key]; Filter = $_.Value } })
        foreach ($h in @($script:ctx.ColButton.Keys)) {
            $b = $script:ctx.ColButton[$h]; $on = Test-ColumnFilterActive $script:ctx.ColFilters[$h]
            $b.Content = [string][char]$(if ($on) { 0x25BC } else { 0x25BE })
            $b.Foreground = (New-Object Windows.Media.BrushConverter).ConvertFromString($(if ($on) { '#0F6CBD' } else { '#9CA3AF' }))
            $b.ToolTip = if ($on) { 'Filtered. Click to change or clear this filter.' } else { 'Filter this column' }
        }
    }
    $script:ctx.ColChanged = {
        & $script:ctx.ColRecalc
        & $script:ctx.Refilter
        $on = @($script:ctx.ColActive)
        & $script:ctx.Idle $(if ($on.Count) { "{0} agent(s) shown, filtered on {1}." -f @($script:ctx.View).Count, (($on | ForEach-Object { $_.Header }) -join ', ') } else { 'Column filters cleared.' })
    }
    $script:ctx.ColClearAll = {
        if ($script:colPop) { $script:colPop.Popup.IsOpen = $false }
        foreach ($f in @($script:ctx.ColFilters.Values)) { $f.Text = ''; $f.Values.Clear() }
        & $script:ctx.ColRecalc
    }
    # Give every column that shows text a header with a funnel; the label stays a label, so clicking it still sorts.
    $script:ctx.InitColumnFilters = {
        foreach ($c in $script:ui.Grid.Columns) {
            if ($c.Header -isnot [string]) { continue }
            $name = [string]$c.Header
            $prop = if ($c -is [Windows.Controls.DataGridBoundColumn]) { [string]$c.Binding.Path.Path } elseif ($name -in 'Status', 'Risk') { $name } else { '' }
            if (-not $prop) { continue }
            $script:ctx.ColName[$c] = $name; $script:ctx.ColProp[$name] = $prop; $script:ctx.ColFilters[$name] = New-ColumnFilter
            $label = New-Object Windows.Controls.TextBlock; $label.Text = $name; $label.VerticalAlignment = 'Center'
            $btn = New-Object Windows.Controls.Button; $btn.Style = $script:w.FindResource('ColFilter'); $btn.Tag = $name
            $btn.Add_Click({ param($s, $e) Show-ColumnFilter -Header ([string]$s.Tag) -Anchor $s })
            $panel = New-Object Windows.Controls.StackPanel; $panel.Orientation = 'Horizontal'
            [void]$panel.Children.Add($label); [void]$panel.Children.Add($btn)
            $script:ctx.ColButton[$name] = $btn
            $c.Header = $panel
        }
        & $script:ctx.ColRecalc
    }
    & $script:ctx.InitColumnFilters

    $script:ctx.FilterActive = {
        [bool]($script:ui.Search.Text.Trim() -or $script:ui.FltActive.IsChecked -or $script:ui.FltBlocked.IsChecked -or
               $script:ui.AgentsOnlyBox.IsChecked -or $null -ne $script:ctx.StaleSet -or $null -ne $script:ctx.RiskSet -or $null -ne $script:ctx.IndicatorSet -or
               $null -ne $script:ctx.OwnerSet -or $null -ne $script:ctx.BlockedSet -or $null -ne $script:ctx.ToolsSet -or $null -ne $script:ctx.PermSet -or $null -ne $script:ctx.AccessSet -or @($script:ctx.ColActive).Count -gt 0)
    }
    $script:ctx.Refilter = { $script:ctx.View.Refresh(); & $script:ctx.Summary; & $script:ctx.Columns; $script:ui.BtnReset.IsEnabled = (& $script:ctx.FilterActive) }

    $script:ctx.Load = {
        & $script:ctx.Busy 'Loading the catalog...'
        try {
            $pkgs = @(Get-Packages)
            & $script:ctx.Busy ("Resolving owners of {0} agents..." -f $pkgs.Count)
            Initialize-UserCache -Ids @($pkgs | ForEach-Object { $_.ownerId })
            $script:ctx.Rows.Clear(); $script:ctx.RowById = @{}; & $script:ctx.ResetFilters
            $onRowChanged = { param($s, $e)
                if ($script:ctx.Bulk) { return }
                if ($e.PropertyName -eq 'Checked' -or $e.PropertyName -eq 'IsBlocked') { $script:ctx.SummaryTimer.Stop(); $script:ctx.SummaryTimer.Start() }
            }
            foreach ($p in ($pkgs | Sort-Object displayName)) {
                $r = New-Object AgentRow
                $r.Id = $p.id; $r.Name = $p.displayName; $r.Publisher = $p.publisher
                $r.Platform = Get-PlatformLabel $p $null
                $r.Hosts = ($p.supportedHosts) -join ','
                $r.Owner = Get-OwnerLabel $p
                $r.Availability = Get-AccessLabel $p.availableTo
                $r.Kind = Get-TypeLabel $p.type
                $r.IsBlocked = [bool]$p.isBlocked
                $r.Modified = if ($p.lastModifiedDateTime) { ([datetimeoffset]$p.lastModifiedDateTime).ToString('yyyy-MM-dd') } else { '' }
                $r.Package = $p
                $r.IdleSort = -1
                $r.add_PropertyChanged($onRowChanged)
                $script:ctx.Rows.Add($r)
                $script:ctx.RowById[$r.Id] = $r
            }
            & $script:ctx.FillInfo
            & $script:ctx.Refilter
            Reset-ShellPages
            $script:ctx.RiskSignals = $null
            if ($script:ui.RiskColsBox.IsChecked -and (& $script:ctx.EnsureRiskSignals)) { & $script:ctx.Refilter }
            if ($script:shell -and $script:shell.Current -eq 'home') { Update-ShellHome }
            & $script:ctx.Idle ("Loaded {0} packages at {1}." -f $pkgs.Count, (Get-Date).ToString('HH:mm:ss'))
        } catch { & $script:ctx.Idle ('Load failed: ' + $_.Exception.Message); [void][Windows.MessageBox]::Show($_.Exception.Message, 'Could not load the catalog', 'OK', 'Error') }
    }

    $script:ctx.ClearStale = { foreach ($r in $script:ctx.Rows) { $r.LastActivity = ''; $r.Idle = ''; $r.IdleSort = -1 }; $script:ctx.StaleSet = $null }
    $script:ctx.ClearRisk  = { foreach ($r in $script:ctx.Rows) { $r.Risk = ''; $r.RiskSort = 0; $r.Alerts = ''; $r.AlertsSort = 0; $r.Detections = ''; $r.DetectionsSort = 0; $r.Why = '' }; $script:ctx.RiskSet = $null }

    # Return every filter control to its neutral value: all agents, nothing narrowed.
    $script:ctx.ResetFilters = {
        $script:ctx.Resetting = $true
        $script:ui.Search.Text = ''; $script:ui.FltAll.IsChecked = $true; $script:ui.AgentsOnlyBox.IsChecked = $false
        $script:ui.StaleBox.SelectedIndex = 0; $script:ui.RiskBox.SelectedIndex = 0; $script:ui.SignalBox.SelectedIndex = 0; $script:ui.NeverSeenBox.IsChecked = $false; $script:ui.MatchAll.IsChecked = $true
        $script:ui.OwnerBox.SelectedIndex = 0; $script:ui.BlockedBox.SelectedIndex = 0; $script:ui.ToolsBox.SelectedIndex = 0; $script:ui.PermBox.SelectedIndex = 0; $script:ui.AccessBox.SelectedIndex = 0
        $script:ui.IndicatorBox.SelectedIndex = 0; $script:ctx.IndicatorSet = $null
        & $script:ctx.ClearAccess; & $script:ctx.ClearStale; & $script:ctx.ClearRisk; & $script:ctx.ClearOwner; & $script:ctx.ClearBlocked; & $script:ctx.ClearTools; & $script:ctx.ClearPerm; & $script:ctx.ColClearAll
        $script:ctx.Resetting = $false
    }

    $script:ctx.ClearTools = { $script:ctx.ToolsSet = $null }
    $script:ctx.ClearAccess = { $script:ctx.AccessSet = $null }

    # Agents by who they are available to (read from the catalog, so it is instant).
    $script:ctx.RunAccess = {
        $tag = [string]$script:ui.AccessBox.SelectedItem.Tag
        if (-not $tag) { & $script:ctx.ClearAccess; & $script:ctx.Refilter; & $script:ctx.Idle 'Access filter cleared.'; return }
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($r in $script:ctx.Rows) { if ([string]$r.Package.availableTo -eq $tag) { [void]$set.Add($r.Id) } }
        $script:ctx.AccessSet = $set
        & $script:ctx.Refilter
        & $script:ctx.Idle ("{0} agent(s): {1}." -f $set.Count, $script:ui.AccessBox.SelectedItem.Content.ToLowerInvariant())
    }
    $script:ctx.ClearPerm  = { foreach ($r in $script:ctx.Rows) { $r.PermNote = '' }; $script:ctx.PermSet = $null }

    # Make sure Defender's per-agent tool records are loaded (once per session; a refresh reuses them).
    $script:ctx.EnsureInfo = {
        if ($script:ctx.InfoTable) { return $true }
        & $script:ctx.Busy 'Reading Defender agent records...'
        try { $script:ctx.InfoTable = Get-AgentInfoTable; & $script:ctx.FillInfo; return $true }
        catch { & $script:ctx.Idle 'Could not read agent records.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Agent records', 'OK', 'Error'); return $false }
    }

    # Agents by what they declare: an MCP server, any tools, or none.
    $script:ctx.RunTools = {
        & $script:ctx.ClearTools
        $mode = [string]$script:ui.ToolsBox.SelectedItem.Tag
        if (-not $mode) { & $script:ctx.Refilter; & $script:ctx.Idle 'Tools filter cleared.'; return }
        if (-not (& $script:ctx.EnsureInfo)) { $script:ui.ToolsBox.SelectedIndex = 0; return }
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($r in $script:ctx.Rows) {
            $i = $script:ctx.InfoTable[$r.Id.ToLowerInvariant()]
            $tools = @(Get-ItemList $i.Tools).Count; $mcp = @(Get-ItemList $i.McpServers).Count
            $hit = switch ($mode) { 'mcp' { $mcp -gt 0 } 'tools' { $tools -gt 0 -or $mcp -gt 0 } 'none' { $tools -eq 0 -and $mcp -eq 0 } }
            if ($hit) { [void]$set.Add($r.Id) }
        }
        $script:ctx.ToolsSet = $set
        & $script:ctx.Refilter
        & $script:ctx.Idle ("{0} agent(s) match: {1}." -f $set.Count, $script:ui.ToolsBox.SelectedItem.Content.ToLowerInvariant())
    }

    # Agents by the Entra permissions their identity holds. Scans every agent that has an identity; results are cached.
    $script:ctx.RunPerm = {
        & $script:ctx.ClearPerm
        $mode = [string]$script:ui.PermBox.SelectedItem.Tag
        if (-not $mode) { & $script:ctx.Refilter; & $script:ctx.Idle 'Permissions filter cleared.'; return }
        if (-not (& $script:ctx.EnsureInfo)) { $script:ui.PermBox.SelectedIndex = 0; return }
        try {
            $withIdentity = @($script:ctx.Rows | Where-Object { $_.Package.agentIdentityId })
            $todo = @($withIdentity | Where-Object { -not $script:ctx.PermCache.ContainsKey($_.Id) })
            if ($todo.Count) {
                & $script:ctx.Busy ("Reading Entra permissions for {0} agents..." -f $todo.Count)
                $items = @($todo | ForEach-Object { @{ Key = $_.Id; ServicePrincipalId = $_.Package.agentIdentityId; BlueprintAppId = $script:ctx.InfoTable[$_.Id.ToLowerInvariant()].BlueprintId } })
                $got = Get-PermissionsBulk -Items $items
                foreach ($k in $got.Keys) { $script:ctx.PermCache[$k] = $got[$k] }
            }
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($r in $withIdentity) {
                $p = @($script:ctx.PermCache[$r.Id])
                if (Test-PermissionMatch -Perms $p -Mode $mode) {
                    [void]$set.Add($r.Id)
                    $r.PermNote = (($p | Select-Object -First 4 | ForEach-Object { "$($_.Resource): $($_.Permission)" }) -join '; ') + $(if ($p.Count -gt 4) { " (+$($p.Count - 4) more)" } else { '' })
                }
            }
            $script:ctx.PermSet = $set
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} agent(s): {1}. Only agents with an Entra identity were checked ({2})." -f $set.Count, $script:ui.PermBox.SelectedItem.Content.ToLowerInvariant(), $withIdentity.Count)
        } catch { & $script:ctx.FilterFailed 'PermBox' 'Permissions scan failed.' 'Permissions' $_.Exception.Message }
    }
    # Copy Defender's declared tools, MCP servers, sharing and channels onto the grid rows.
    $script:ctx.FillInfo = {
        if (-not $script:ctx.InfoTable) { return }
        foreach ($r in $script:ctx.Rows) {
            $i = $script:ctx.InfoTable[$r.Id.ToLowerInvariant()]
            if (-not $i) { $r.ToolCount = '0'; $r.ToolCountSort = 0; continue }
            $toolCount = @(Get-ItemList $i.Tools).Count
            $r.ToolCount = [string]$toolCount; $r.ToolCountSort = $toolCount
            $r.ToolsText = Get-NameText $i.Tools; $r.Mcp = Get-NameText $i.McpServers
            $r.Platform = Get-PlatformLabel $r.Package $i
            $r.SharedCount = [string][int]$i.SharedCount; $r.Channels = ($i.Channels -join ', ')
        }
    }

    # Show only the columns that matter for the filters that are on.
    $script:ctx.Columns = {
        $on = @{
            'Last activity' = ($null -ne $script:ctx.StaleSet); 'Idle days' = ($null -ne $script:ctx.StaleSet)
            'Risk' = ($null -ne $script:ctx.RiskSet); 'Alerts' = ($null -ne $script:ctx.RiskSet); 'Detections' = ($null -ne $script:ctx.RiskSet); 'Why' = ($null -ne $script:ctx.RiskSet)
            'Suggested owner' = ($null -ne $script:ctx.OwnerSet); 'Ownership note' = ($null -ne $script:ctx.OwnerSet)
            'Blocked for' = ($null -ne $script:ctx.BlockedSet)
            'Tools' = ([bool]$script:ui.DetailColsBox.IsChecked -or $null -ne $script:ctx.ToolsSet); 'MCP servers' = ([bool]$script:ui.DetailColsBox.IsChecked -or $null -ne $script:ctx.ToolsSet)
            'Shared with' = [bool]$script:ui.DetailColsBox.IsChecked; 'Channels' = [bool]$script:ui.DetailColsBox.IsChecked
            'Permissions held' = ($null -ne $script:ctx.PermSet)
            'Available to' = ([bool]$script:ui.DetailColsBox.IsChecked -or $null -ne $script:ctx.AccessSet)
            'Risk indicators' = ([bool]$script:ui.RiskColsBox.IsChecked -or $null -ne $script:ctx.IndicatorSet)
            'Entra risk' = ([bool]$script:ui.RiskColsBox.IsChecked -or $null -ne $script:ctx.IndicatorSet)
        }
        $dropped = $false
        foreach ($c in $script:ui.Grid.Columns) {
            $h = if ($script:ctx.ColName.ContainsKey($c)) { $script:ctx.ColName[$c] } elseif ($c.Header -is [string]) { $c.Header } else { $null }
            if ($h -and $on.ContainsKey($h)) {
                $c.Visibility = if ($on[$h]) { 'Visible' } else { 'Collapsed' }
                if (-not $on[$h] -and $script:ctx.ColFilters.ContainsKey($h) -and (Test-ColumnFilterActive $script:ctx.ColFilters[$h])) { $script:ctx.ColFilters[$h].Text = ''; $script:ctx.ColFilters[$h].Values.Clear(); $dropped = $true }
            }
        }
        if ($dropped) { & $script:ctx.ColRecalc; $script:ctx.View.Refresh(); & $script:ctx.Summary }
    }

    $script:ctx.ClearOwner = {
        $script:ctx.OwnerMode = 'owner'
        foreach ($r in $script:ctx.Rows) { $r.Suggested = ''; $r.OwnerNote = '' }
        $script:ctx.OwnerSet = $null; $script:ctx.Suggest = @{}
    }
    $script:ctx.ClearBlocked = {
        foreach ($r in $script:ctx.Rows) { $r.BlockedFor = ''; $r.BlockedForSort = -1 }
        $script:ctx.BlockedSet = $null
    }

    # Shared agents without a usable owner, each with the replacement the resolver would pick.
    $script:ctx.RunOwner = {
        & $script:ctx.ClearOwner
        $ownerTag = [string]$script:ui.OwnerBox.SelectedItem.Tag
        if ($ownerTag -in 'nosponsor', 'noboth') { & $script:ctx.RunSponsor ($ownerTag -eq 'noboth'); return }
        if (-not $ownerTag) { & $script:ctx.Refilter; & $script:ctx.Idle 'Ownership filter cleared.'; return }
        & $script:ctx.Busy 'Checking owners of shared agents...'
        try {
            $report = Get-OwnerReport -Packages @($script:ctx.Rows | ForEach-Object { $_.Package })
            & $script:ctx.ApplyOwnerReport $report.Items
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} shared agent(s) need an owner: {1} with a suggestion, {2} to assign manually. {3} org-published and {4} ownerless Copilot Studio agent(s) cannot be reassigned through the API." -f
                $report.Items.Count, $script:ctx.Suggest.Count, ($report.Items.Count - $script:ctx.Suggest.Count), $report.OrgPublished, $report.NoOwner)
        } catch { & $script:ctx.FilterFailed 'OwnerBox' 'Ownership check failed.' 'Ownership' $_.Exception.Message }
    }

    # Agent identities with no sponsor (and, when asked, no owner), each with who the resolver would add.
    $script:ctx.RunSponsor = {
        param([bool]$WithOwners)
        & $script:ctx.Busy 'Checking sponsors of agent identities...'
        try {
            $report = Get-AccountabilityReport -Packages @($script:ctx.Rows | ForEach-Object { $_.Package }) -IncludeOwners:$WithOwners
            $script:ctx.OwnerMode = 'sponsor'
            & $script:ctx.ApplyOwnerReport $report.Items
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} agent identit{1} need a {2}: {3} with a suggestion, {4} to add by hand. {5} agent(s) have no Entra identity and {6} could not be read. Press Apply suggested to add them." -f
                $report.Items.Count, $(if ($report.Items.Count -eq 1) { 'y' } else { 'ies' }), $(if ($WithOwners) { 'sponsor or owner' } else { 'sponsor' }), $script:ctx.Suggest.Count, ($report.Items.Count - $script:ctx.Suggest.Count), $report.NoIdentity, $report.Unreadable)
        } catch { & $script:ctx.FilterFailed 'OwnerBox' 'Sponsor check failed.' 'Sponsors' $_.Exception.Message }
    }

    # Add the suggested sponsor (and owner) to the selected rows' agent identities.
    $script:ctx.AssignSponsors = {
        param([object[]]$Rows)
        $items = @($Rows | ForEach-Object { $script:ctx.Suggest[$_.Id] } | Where-Object { $_ })
        if ($items.Count -eq 0) { return }
        $names = ($items | Select-Object -First 12 | ForEach-Object { "  - $($_.DisplayName)  ->  $($_.Proposed)" }) -join "`n"
        if ([Windows.MessageBox]::Show("Add the suggested sponsor to $($items.Count) agent identit$(if ($items.Count -eq 1) { 'y' } else { 'ies' })?`n`n$names", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        try {
            if (-not (Test-GraphScope 'AgentIdentity.ReadWrite.All')) { & $script:ctx.Busy 'Granting write access to agent identities: finish the sign-in window...'; Request-GraphScope 'AgentIdentity.ReadWrite.All' }
        } catch { & $script:ctx.Idle 'Sign-in failed.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Sign-in', 'OK', 'Error'); return }
        & $script:ctx.NewLogPath 'accountability'
        & $script:ctx.Busy ("Adding accountability for {0} agent(s)..." -f $items.Count)
        $recs = @(Invoke-AccountabilityAssign -Items $items -PassThru)
        foreach ($rec in $recs) {
            if ($rec.Result -ne 'Done') { continue }
            $row = $script:ctx.RowById[[string]$rec.Id]
            if ($row) { $row.Suggested = "Added: $($rec.User)"; $row.Checked = $false; $script:ctx.Suggest.Remove([string]$rec.Id) }
        }
        $script:ctx.LastRun = @($recs | Where-Object { $_.Result -eq 'Done' })
        $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
        & $script:ctx.Refilter
        & $script:ctx.Idle ("Accountability: {0} added, {1} failed. Log: {2}" -f $script:ctx.LastRun.Count, $failed.Count, $script:OutFile)
        if ($failed.Count) {
            $why = Get-FailureSummary $failed
            [void][Windows.MessageBox]::Show("$($failed.Count) change(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
        }
    }

    # Agents that have stayed blocked for the chosen number of days.
    $script:ctx.RunBlocked = {
        & $script:ctx.ClearBlocked
        $tag = [string]$script:ui.BlockedBox.SelectedItem.Tag
        if (-not $tag) { & $script:ctx.Refilter; & $script:ctx.Idle 'Blocked filter cleared.'; return }
        & $script:ctx.Busy 'Looking up when agents were blocked...'
        try {
            $days = [int]$tag
            $found = @(Get-DeleteCandidates -MinDays $days -IncludeUnknown:($days -eq 0) -Packages @($script:ctx.Rows | ForEach-Object { $_.Package }))
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($c in $found) {
                [void]$set.Add($c.Id)
                $row = $script:ctx.RowById[[string]$c.Id]
                if (-not $row) { continue }
                $row.BlockedFor = if ($null -ne $c.DaysBlocked) { "$($c.DaysBlocked) days" } else { 'unknown' }
                $row.BlockedForSort = if ($null -ne $c.DaysBlocked) { [int]$c.DaysBlocked } else { -1 }
            }
            $script:ctx.BlockedSet = $set
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} agent(s) blocked {1}. Delete them in the admin center (Agents > All agents > Delete); the catalog API has no delete." -f $found.Count, $(if ($days -eq 0) { 'for any time' } else { "$days+ days" }))
        } catch { & $script:ctx.FilterFailed 'BlockedBox' 'Blocked filter failed.' 'Blocked filter' $_.Exception.Message }
    }

    # Reassign the given rows through the shared reassign routine and refresh the Owner column.
    $script:ctx.ReassignRows = {
        param([object[]]$Items, [string]$Label)
        & $script:ctx.NewLogPath 'owners'
        & $script:ctx.Busy ("Reassigning {0} agent(s)..." -f $Items.Count)
        $recs = @(Invoke-OwnerReassign -Items $Items -PassThru)
        foreach ($rec in $recs) {
            if ($rec.Result -ne 'Done') { continue }
            $row = $script:ctx.RowById[[string]$rec.Id]
            if ($row) { $row.Package.ownerId = $rec.NewOwner; $row.Owner = Get-OwnerLabel $row.Package; $row.Checked = $false }
        }
        $done = @($recs | Where-Object { $_.Result -eq 'Done' }).Count; $failed = @($recs | Where-Object { $_.Result -eq 'Failed' }).Count
        & $script:ctx.Refilter
        & $script:ctx.Idle ("{0}: {1} reassigned, {2} failed. Log: {3}" -f $Label, $done, $failed, $script:OutFile)
        if ($failed) {
            $why = Get-FailureSummary $recs
            if ($why -match 'FailedDependency|424') { $why += "`n`nThe service reported a failed dependency and gave no reason. The service can refuse Copilot Studio reassignments even for an agent with a valid owner, and even when reassigning to its current owner, so it is not about who the owners are. Try Assign new owner in the Microsoft 365 admin center, or set the owner in Copilot Studio itself." }
            [void][Windows.MessageBox]::Show("$failed agent(s) failed:`n`n$why", 'Some reassignments failed', 'OK', 'Warning')
        }
    }
    # Run the stale finder for the current dropdown value (or clear it for "None").
    $script:ctx.RunStale = {
        $tag = [string]$script:ui.StaleBox.SelectedItem.Tag
        $script:ui.NeverSeenBox.IsEnabled = $tag.StartsWith('activity')
        & $script:ctx.ClearStale
        if (-not $tag) { & $script:ctx.Refilter; & $script:ctx.Idle 'Stale filter cleared.'; return }
        $by, $days = $tag -split ':'; $days = [int]$days
        & $script:ctx.Busy ("Finding agents with no {0} for {1}+ days..." -f $(if ($by -eq 'activity') { 'activity' } else { 'manifest change' }), $days)
        try {
            $never = [bool]$script:ui.NeverSeenBox.IsChecked -and $by -eq 'activity'
            $found = @(Get-StalePackages -Days $days -By $by -IncludeNeverSeen:$never -Packages @($script:ctx.Rows | ForEach-Object { $_.Package }))
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($m in $found) {
                [void]$set.Add($m.id)
                $row = $script:ctx.RowById[[string]$m.id]
                if (-not $row) { continue }
                if ($m.StaleSince) {
                    $row.LastActivity = $m.StaleSince.ToString('yyyy-MM-dd')
                    $row.Idle = [string][int]([datetimeoffset]::UtcNow - $m.StaleSince).TotalDays
                    $row.IdleSort = [int]$row.Idle
                } else { $row.LastActivity = 'never seen'; $row.Idle = ''; $row.IdleSort = 99999 }
            }
            $script:ctx.StaleSet = $set
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} agent(s) match the stale filter." -f $found.Count)
        } catch { & $script:ctx.FilterFailed 'StaleBox' 'Stale filter failed.' 'Stale filter' $_.Exception.Message }
    }

    # Run the risky finder for the current dropdown value (or clear it for "None").
    $script:ctx.RunRisk = {
        $sev = [string]$script:ui.RiskBox.SelectedItem.Tag
        & $script:ctx.ClearRisk
        if (-not $sev) { & $script:ctx.Refilter; & $script:ctx.Idle 'Risk filter cleared.'; return }
        & $script:ctx.Busy "Finding agents with risk signals at $sev or above..."
        try {
            $found = @(Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity $sev -Source ([string]$script:ui.SignalBox.SelectedItem.Tag) -Packages @($script:ctx.Rows | ForEach-Object { $_.Package }))
            $set = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($m in $found) {
                [void]$set.Add($m.id)
                $row = $script:ctx.RowById[[string]$m.id]
                if (-not $row) { continue }
                $row.Risk = $m.RiskSeverity; $row.RiskSort = Get-SevRank $m.RiskSeverity
                $row.Alerts = [string]$m.RiskAlerts; $row.AlertsSort = [int]$m.RiskAlerts
                $row.Detections = [string]$m.RiskDetections; $row.DetectionsSort = [int]$m.RiskDetections
                $row.Why = $m.RiskReasons
            }
            $script:ctx.RiskSet = $set
            & $script:ctx.Refilter
            & $script:ctx.Idle ("{0} agent(s) flagged by {1} at {2} or above (last 30 days)." -f $found.Count, $script:ui.SignalBox.SelectedItem.Content.ToLowerInvariant(), $sev)
        } catch { & $script:ctx.FilterFailed 'RiskBox' 'Risk filter failed.' 'Risk filter' $_.Exception.Message }
    }

    # Read Defender's risk indicators and, with the permission, Entra's risk detections once, and copy them onto the rows.
    $script:ctx.EnsureRiskSignals = {
        if ($null -ne $script:ctx.RiskSignals) { return $true }
        try {
            & $script:ctx.Busy 'Reading risk indicators from Microsoft Defender...'
            $pk = @($script:ctx.Rows | ForEach-Object { $_.Package })
            $nodes = @(Get-AgentRiskIndicators)
            $detections = $null; $users = @{}; $script:ctx.EntraNote = ''
            if (Test-GraphScope 'IdentityRiskEvent.Read.All') {
                & $script:ctx.Busy 'Reading risk detections from Microsoft Entra ID Protection...'
                try { $detections = @(Get-AgentRiskDetections); $users = try { Get-AgentUserIdsByIdentity } catch { @{} } }
                catch { $script:ctx.EntraNote = 'Entra risk detections could not be read: ' + $_.Exception.Message }
            } else { $script:ctx.EntraNote = 'Entra risk detections need the IdentityRiskEvent.Read.All permission: run -SignIn once.' }
            $script:ctx.RiskSignals = Get-RiskSignalMap -Packages $pk -Nodes $nodes -Detections $detections -UsersByIdentity $users
            & $script:ctx.FillRiskSignals
            $true
        } catch { & $script:ctx.Idle 'Could not read risk indicators.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Risk indicators', 'OK', 'Error'); $false }
    }
    $script:ctx.FillRiskSignals = {
        if ($null -eq $script:ctx.RiskSignals) { return }
        foreach ($r in $script:ctx.Rows) {
            $c = Get-RiskSignalCells $script:ctx.RiskSignals[$r.Id.ToLowerInvariant()]
            $r.Indicators = $c.Indicators; $r.IndicatorsSort = $c.IndicatorsSort; $r.EntraRisk = $c.EntraRisk; $r.EntraRiskSort = $c.EntraRiskSort
        }
    }
    # Agents by their risk indicators or Entra detections, for the current dropdown value (or clear it for "None").
    $script:ctx.RunIndicators = {
        $mode = [string]$script:ui.IndicatorBox.SelectedItem.Tag
        $script:ctx.IndicatorSet = $null
        if (-not $mode) { & $script:ctx.Refilter; & $script:ctx.Idle 'Indicators filter cleared.'; return }
        if (-not (& $script:ctx.EnsureRiskSignals)) { $script:ui.IndicatorBox.SelectedIndex = 0; return }
        $set = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($r in $script:ctx.Rows) { if (Test-RiskSignalMatch -Entry $script:ctx.RiskSignals[$r.Id.ToLowerInvariant()] -Mode $mode) { [void]$set.Add($r.Id) } }
        $script:ctx.IndicatorSet = $set
        & $script:ctx.Refilter
        & $script:ctx.Idle (("{0} agent(s) match: {1}." -f $set.Count, [string]$script:ui.IndicatorBox.SelectedItem.Content) + $(if ($script:ctx.EntraNote) { ' ' + $script:ctx.EntraNote } else { '' }))
    }
    $script:ctx.Confirm = {
        param([object[]]$Rows, [string]$Verb)
        [bool](New-ConfirmDialog -Rows $Rows -Verb $Verb -Owner $script:w).ShowDialog()
    }

    $script:ctx.Apply = {
        param([string]$Verb, [object[]]$Rows)
        if (-not (& $script:ctx.Confirm $Rows $Verb)) { return }
        & $script:ctx.NewLogPath 'run'
        $script:DisableIdentity = [bool]$script:ui.IdentityBox.IsChecked
        & $script:ctx.Busy ("{0}ing {1} agent(s)..." -f $Verb, $Rows.Count)
        $recs = @(Invoke-PackageAction -Packages @($Rows | ForEach-Object { $_.Package | Add-Member -NotePropertyName isBlocked -NotePropertyValue $_.IsBlocked -Force -PassThru }) -Action $Verb.ToLowerInvariant() -PassThru)
        foreach ($rec in $recs) {
            if ($rec.Result -eq 'Done') {
                $row = $script:ctx.RowById[[string]$rec.Id]
                if ($row) { $row.IsBlocked = ($Verb -eq 'Block'); $row.Package.isBlocked = $row.IsBlocked; $row.Checked = $false }
            }
        }
        $script:ctx.LastRun = $recs
        $done = @($recs | Where-Object { $_.Result -eq 'Done' }).Count; $failed = @($recs | Where-Object { $_.Result -eq 'Failed' }).Count
        & $script:ctx.Refilter
        & $script:ctx.Idle ("{0}: {1} done, {2} failed. Log: {3}" -f $Verb, $done, $failed, $script:OutFile)
        if ($failed) {
            $why = Get-FailureSummary $recs
            [void][Windows.MessageBox]::Show("$failed agent(s) failed:`n`n$why", 'Some actions failed', 'OK', 'Warning')
        }
    }

    # ---- wiring ----

    $script:ui.BtnRefresh.Add_Click({ & $script:ctx.Load })
    if ($script:UpdateAvailable) { $script:ui.BtnNewVersion.Visibility = 'Visible' }
    $script:ui.BtnNewVersion.Add_Click({ Start-Process $script:LatestPage })
    Register-TypingPause $script:ui.Search { if (-not $script:ctx.Resetting) { & $script:ctx.Refilter } }
    foreach ($b in 'FltAll', 'FltActive', 'FltBlocked') { $script:ui[$b].Add_Click({ & $script:ctx.Refilter }) }
    $script:ui.AgentsOnlyBox.Add_Click({ & $script:ctx.Refilter })
    foreach ($b in 'MatchAll', 'MatchAny') { $script:ui[$b].Add_Click({ & $script:ctx.Refilter }) }
    $script:ui.StaleBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunStale } })
    $script:ui.NeverSeenBox.Add_Click({ if ($script:ui.StaleBox.SelectedIndex -gt 0) { & $script:ctx.RunStale } })
    $script:ui.RiskBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunRisk } })
    $script:ui.SignalBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting -and $script:ui.RiskBox.SelectedIndex -gt 0) { & $script:ctx.RunRisk } })
    $script:ui.DetailColsBox.Add_Click({
        if ($script:ui.DetailColsBox.IsChecked -and -not $script:ctx.InfoTable) {
            & $script:ctx.Busy 'Reading Defender agent records...'
            try { $script:ctx.InfoTable = Get-AgentInfoTable; & $script:ctx.FillInfo; & $script:ctx.Idle 'Tools and sharing columns loaded.' }
            catch { $script:ui.DetailColsBox.IsChecked = $false; & $script:ctx.Idle 'Could not read agent records.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Tools and sharing columns', 'OK', 'Error') }
        }
        & $script:ctx.Refilter
    })
    $script:ui.RiskColsBox.Add_Click({
        if ($script:ui.RiskColsBox.IsChecked) {
            if (& $script:ctx.EnsureRiskSignals) { & $script:ctx.Idle ('Risk indicator columns loaded.' + $(if ($script:ctx.EntraNote) { ' ' + $script:ctx.EntraNote } else { '' })) }
            else { $script:ui.RiskColsBox.IsChecked = $false }
        }
        & $script:ctx.Refilter
    })
    $script:ui.IndicatorBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunIndicators } })
    $script:ctx.ShowDetails = {
        param($tab)
        $row = $script:ui.Grid.SelectedItem
        if (-not $row) { return }
        $win = New-DetailWindow -Row $row -Owner $script:w
        if ($tab -eq 'AI') { $win.FindName('Tabs').SelectedItem = $win.FindName('TabAi') }
        $win.ShowDialog() | Out-Null
    }
    $script:ui.BtnAi.Add_Click({ & $script:ctx.ShowDetails 'AI' })
    $script:ui.BtnDetails.Add_Click({ & $script:ctx.ShowDetails })
    $script:ui.Grid.Add_MouseDoubleClick({ param($s, $e) if ($e.OriginalSource -is [Windows.Controls.TextBlock] -or $e.OriginalSource -is [Windows.Controls.Border]) { & $script:ctx.ShowDetails } })
    $script:ui.Grid.Add_SelectionChanged({ $script:ui.BtnDetails.IsEnabled = ($null -ne $script:ui.Grid.SelectedItem); $script:ui.BtnAi.IsEnabled = ($null -ne $script:ui.Grid.SelectedItem) })
    $script:ui.ToolsBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunTools } })
    $script:ui.PermBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunPerm } })
    $script:ui.AccessBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunAccess } })
    $script:ui.OwnerBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunOwner } })
    $script:ui.BlockedBox.Add_SelectionChanged({ if (-not $script:ctx.Resetting) { & $script:ctx.RunBlocked } })

    $script:ui.BtnApplyOwner.Add_Click({
        $rows = @($script:ctx.Rows | Where-Object { $_.Checked -and $script:ctx.Suggest.ContainsKey($_.Id) })
        if ($rows.Count -eq 0) { return }
        if ($script:ctx.OwnerMode -eq 'sponsor') { & $script:ctx.AssignSponsors $rows; return }
        $items = @($rows | ForEach-Object { $s = $script:ctx.Suggest[$_.Id]
            [pscustomobject]@{ Id = $_.Id; DisplayName = $_.Name; CurrentOwnerId = $_.Package.ownerId; NewOwnerId = $s.ProposedId; NewOwnerUpn = $s.Proposed; Source = $s.Source } })
        $names = ($items | Select-Object -First 12 | ForEach-Object { "  - $($_.DisplayName)  ->  $($_.NewOwnerUpn)" }) -join "`n"
        if ([Windows.MessageBox]::Show("Assign the suggested owner to $($items.Count) agent(s)?`n`n$names", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
        & $script:ctx.ReassignRows $items 'Apply suggested owners'
    })

    $script:ui.BtnRestrict.Add_Click({
        $rows = @($script:ctx.Rows | Where-Object { $_.Checked })
        if ($rows.Count -eq 0) { return }
        $choice = Read-RestrictChoice -Rows $rows -Owner $script:w
        if (-not $choice) { return }
        & $script:ctx.NewLogPath 'access'
        & $script:ctx.Busy ("Changing who can use {0} agent(s)..." -f $rows.Count)
        $recs = @(Invoke-AvailabilityChange -Packages @($rows | ForEach-Object { $_.Package }) -To $choice.To -Entities $choice.Entities -OwnerOnly:$choice.OwnerOnly -IncludeDeployment:$choice.Deploy -PassThru)
        foreach ($rec in $recs) {
            if ($rec.Result -notin 'Done', 'Skipped') { continue }
            $row = $script:ctx.RowById[[string]$rec.Id]
            if ($row) { $row.Package.availableTo = $rec.NewAvailableTo; $row.Availability = Get-AccessLabel $rec.NewAvailableTo; $row.Checked = $false }
        }
        $script:ctx.LastRun = @($recs | Where-Object { $_.Result -eq 'Done' })
        if ($null -ne $script:ctx.AccessSet) { & $script:ctx.RunAccess } else { & $script:ctx.Refilter }
        $done = $script:ctx.LastRun.Count; $failed = @($recs | Where-Object { $_.Result -eq 'Failed' }).Count; $same = @($recs | Where-Object { $_.Result -eq 'Skipped' }).Count
        & $script:ctx.Idle ("Access: {0} changed, {1} already set, {2} failed. Log: {3}" -f $done, $same, $failed, $script:OutFile)
        if ($failed) {
            $why = Get-FailureSummary $recs
            [void][Windows.MessageBox]::Show("$failed agent(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
        }
    })

    # The Entra risk of the ticked agents, after asking for the permission. Returns $null (having said why) when it cannot be read.
    $script:ctx.ReadRisk = {
        param([object[]]$Rows)
        try {
            if (-not ((Test-GraphScope 'IdentityRiskyAgent.Read.All') -or (Test-GraphScope 'IdentityRiskyAgent.ReadWrite.All'))) { & $script:ctx.Busy 'Granting read access to agent risk: finish the sign-in window...'; Request-GraphScope 'IdentityRiskyAgent.Read.All' }
            & $script:ctx.Busy 'Reading the Entra risk of the selected agents...'
            Get-AgentRiskStates @($Rows | ForEach-Object { $_.Package.agentIdentityId })
        } catch { & $script:ctx.Idle 'Could not read agent risk.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Entra agent risk', 'OK', 'Error'); $null }
    }
    # Changing agent risk needs the write scope; ask for it only after the change is confirmed.
    $script:ctx.GrantRiskWrite = {
        if (Test-GraphScope 'IdentityRiskyAgent.ReadWrite.All') { return $true }
        try { & $script:ctx.Busy 'Granting access to change agent risk: finish the sign-in window...'; Request-GraphScope 'IdentityRiskyAgent.ReadWrite.All'; $true }
        catch { & $script:ctx.Idle 'Could not get access to change agent risk.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Entra agent risk', 'OK', 'Error'); $false }
    }
    $script:ctx.RiskList = {
        param([object[]]$Rows, [hashtable]$States)
        $list = ($Rows | Select-Object -First 12 | ForEach-Object { "  - {0}    (Entra risk now: {1})" -f $_.Name, (Format-AgentRisk $States[[string]$_.Package.agentIdentityId]) }) -join "`n"
        if ($Rows.Count -gt 12) { $list += "`n  ... and $($Rows.Count - 12) more" }
        $list
    }

    $script:ctx.ConfirmCompromised = {
        param([object[]]$Pick)
        $rows = @(if ($Pick) { $Pick | Where-Object { $_.Package.agentIdentityId } } else { $script:ctx.Rows | Where-Object { $_.Checked -and $_.Package.agentIdentityId } })
        if ($rows.Count -eq 0) { return }
        $states = & $script:ctx.ReadRisk $rows
        if ($null -eq $states) { return }
        $pending = @($rows | Where-Object { $s = $states[[string]$_.Package.agentIdentityId]; -not $s -or $s.State -ne 'confirmedCompromised' })
        if ($pending.Count -eq 0) { & $script:ctx.Idle 'Those agents are already confirmed as compromised.'; return }
        $text = "Confirm $($pending.Count) agent$(if ($pending.Count -ne 1) { 's' }) as compromised in Microsoft Entra?`n`n$(& $script:ctx.RiskList $pending $states)`n`nEntra sets the risk level to High. A Conditional Access policy that blocks high agent risk then blocks them. Undo last run dismisses the risk."
        if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', 'Warning', 'No') -ne 'Yes') { & $script:ctx.Idle 'Cancelled.'; return }
        if (-not (& $script:ctx.GrantRiskWrite)) { return }
        & $script:ctx.NewLogPath 'compromise'
        & $script:ctx.Busy ("Confirming {0} agent(s) as compromised..." -f $pending.Count)
        $recs = @(Invoke-AgentRiskAction -Packages @($pending | ForEach-Object { $_.Package }) -Action confirmCompromised -WaitSeconds 0 -PassThru)
        foreach ($rec in @($recs | Where-Object { $_.Result -in 'Done', 'Skipped' })) {
            $row = $script:ctx.RowById[[string]$rec.Id]
            if ($row) { $row.Checked = $false }
        }
        $script:ctx.LastRun = @($recs | Where-Object { $_.Result -eq 'Done' })
        $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
        & $script:ctx.Refilter
        & $script:ctx.Idle ("Compromised: {0} accepted by Entra, {1} failed. Entra shows the new state in the Risky agents report within a few minutes. Log: {2}" -f $script:ctx.LastRun.Count, $failed.Count, $script:OutFile)
        if ($failed.Count) {
            $why = Get-FailureSummary $failed
            [void][Windows.MessageBox]::Show("$($failed.Count) agent(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
        }
    }

    $script:ctx.ClearCompromised = {
        $rows = @($script:ctx.Rows | Where-Object { $_.Checked -and $_.Package.agentIdentityId })
        if ($rows.Count -eq 0) { return }
        $states = & $script:ctx.ReadRisk $rows
        if ($null -eq $states) { return }
        $pending = @($rows | Where-Object { $s = $states[[string]$_.Package.agentIdentityId]; -not $s -or $s.State -in 'atRisk', 'confirmedCompromised' })
        if ($pending.Count -eq 0) { & $script:ctx.Idle 'None of the selected agents has an active Entra risk to clear.'; return }
        $text = "Clear the Entra risk of $($pending.Count) agent$(if ($pending.Count -ne 1) { 's' })?`n`n$(& $script:ctx.RiskList $pending $states)`n`nThis dismisses the risk, whether it was confirmed by an administrator or raised by Entra, so a Conditional Access policy that blocks high agent risk stops blocking them. Entra then shows them as dismissed, and the earlier detection stays in its history. Entra applies it within a few minutes."
        if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { & $script:ctx.Idle 'Cancelled.'; return }
        if (-not (& $script:ctx.GrantRiskWrite)) { return }
        & $script:ctx.NewLogPath 'clear-risk'
        & $script:ctx.Busy ("Clearing the Entra risk of {0} agent(s)..." -f $pending.Count)
        $recs = @(Invoke-AgentRiskAction -Packages @($pending | ForEach-Object { $_.Package }) -Action dismiss -WaitSeconds 0 -PassThru)
        foreach ($rec in @($recs | Where-Object { $_.Result -in 'Done', 'Skipped' })) {
            $row = $script:ctx.RowById[[string]$rec.Id]
            if ($row) { $row.Checked = $false }
        }
        # A dismissal cannot be undone, so it is not offered to Undo last run.
        $script:ctx.LastRun = @()
        $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
        & $script:ctx.Refilter
        & $script:ctx.Idle ("Clear flag: {0} accepted by Entra, {1} had no active risk, {2} failed. Entra shows it within a few minutes. Log: {3}" -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count, @($recs | Where-Object { $_.Result -eq 'Skipped' }).Count, $failed.Count, $script:OutFile)
        if ($failed.Count) {
            $why = Get-FailureSummary $failed
            [void][Windows.MessageBox]::Show("$($failed.Count) agent(s) failed:`n`n$why", 'Some changes failed', 'OK', 'Warning')
        }
    }

    $script:ctx.CheckConditionalAccess = { Show-ShellPage 'ca' }
    $script:ctx.RevokeSessions = {
        param([object[]]$Pick)
        $hasIdentity = { $_.Package.agentIdentityId -or @($_.Package.elementTypes) -contains 'AgenticUserTemplates' }
        $rows = @(if ($Pick) { $Pick | Where-Object $hasIdentity } else { $script:ctx.Rows | Where-Object { $_.Checked } | Where-Object $hasIdentity })
        if ($rows.Count -eq 0) { & $script:ctx.Idle 'The ticked agents have no Entra agent identity, so they have no agent user account to revoke.'; return }
        try {
            if (-not (Test-GraphScope 'User.RevokeSessions.All')) { & $script:ctx.Busy 'Granting the right to revoke sessions: finish the sign-in window...'; Request-GraphScope 'User.RevokeSessions.All' }
            & $script:ctx.Busy 'Finding the agent user accounts of the ticked agents...'
            $targets = @(Get-AgentSessionTargets -Packages @($rows | ForEach-Object { $_.Package }))
        } catch { & $script:ctx.Idle 'Could not read the agent user accounts.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Revoke sessions', 'OK', 'Error'); return }
        $ready = @($targets | Where-Object { @($_.AgentUsers).Count })
        if ($ready.Count -eq 0) { & $script:ctx.Idle 'None of the ticked agents has an agent user account. An agent identity''s own tokens cannot be revoked; block the agent to stop new ones.'; return }
        $n = @($ready | ForEach-Object { $_.AgentUsers }).Count
        $list = (($ready | Select-Object -First 12 | ForEach-Object { "  - {0}    ({1} agent user account(s))" -f $_.Agent, @($_.AgentUsers).Count }) -join "`n") + $(if ($ready.Count -gt 12) { "`n  ... and $($ready.Count - 12) more" } else { '' })
        $text = "Revoke the sessions of $n agent user account(s)?`n`n$list`n`nEntra ends their sessions within a few minutes: refresh tokens stop working, and Exchange, SharePoint, Teams and Microsoft Graph refuse the access tokens already issued. The agents sign in again on their own, subject to any block in place. An agent identity's own tokens cannot be revoked.`n`nThis cannot be undone, and needs nothing undone." + $(if ($targets.Count -gt $ready.Count) { "`n`n$($targets.Count - $ready.Count) ticked agent(s) have no agent user account and are left out." } else { '' })
        if ([Windows.MessageBox]::Show($text, 'Confirm the action', 'YesNo', 'Warning', 'No') -ne 'Yes') { & $script:ctx.Idle 'Cancelled.'; return }
        & $script:ctx.NewLogPath 'revoke-sessions'
        & $script:ctx.Busy ("Revoking the sessions of {0} agent user account(s)..." -f $n)
        $recs = @(Invoke-AgentSessionRevoke -Targets $ready -PassThru)
        # A revocation cannot be undone, so it is not offered to Undo last run.
        $script:ctx.LastRun = @()
        $failed = @($recs | Where-Object { $_.Result -eq 'Failed' })
        & $script:ctx.Refilter
        & $script:ctx.Idle ("Sessions revoked for {0} agent user account(s), {1} failed. Entra applies it within a few minutes. Log: {2}" -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count, $failed.Count, $script:OutFile)
        if ($failed.Count) { [void][Windows.MessageBox]::Show("$($failed.Count) account(s) could not be revoked:`n`n$(Get-FailureSummary $failed)", 'Some changes failed', 'OK', 'Warning') }
    }
    $script:ui.BtnCompromise.Add_Click({
        $m = $script:ui.BtnCompromise.ContextMenu
        $m.PlacementTarget = $script:ui.BtnCompromise
        $m.Placement = 'Top'
        $m.IsOpen = $true
    })
    $script:ui.BtnCompromise.ContextMenu.Items[0].Add_Click({ & $script:ctx.ConfirmCompromised })
    $script:ui.BtnCompromise.ContextMenu.Items[1].Add_Click({ & $script:ctx.ClearCompromised })
    $script:ui.BtnCompromise.ContextMenu.Items[2].Add_Click({ & $script:ctx.CheckConditionalAccess })
    $script:ui.BtnCompromise.ContextMenu.Items[3].Add_Click({ & $script:ctx.RevokeSessions })
    $script:ui.BtnAssign.Add_Click({
        $checked = @($script:ctx.Rows | Where-Object { $_.Checked })
        $rows = @($checked | Where-Object { Test-Reassignable $_.Package })
        if ($rows.Count -eq 0) { return }
        $owner = Read-OwnerPrompt -Count $rows.Count -Owner $script:w
        if (-not $owner) { return }
        $items = @($rows | Where-Object { $_.Package.ownerId -ne $owner.Id } | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; DisplayName = $_.Name; CurrentOwnerId = $_.Package.ownerId; NewOwnerId = $owner.Id; NewOwnerUpn = $owner.Upn; Source = 'Manual' } })
        if ($items.Count -eq 0) { & $script:ctx.Idle 'Those agents already belong to that user.'; return }
        if ($checked.Count -gt $rows.Count) {
            [void][Windows.MessageBox]::Show(("{0} of the {1} selected agents are not shared agents and were left out: the service only reassigns Copilot Studio shared agents that already have an owner." -f ($checked.Count - $rows.Count), $checked.Count), 'Assign owner', 'OK', 'Information')
        }
        $names = ($items | Select-Object -First 12 | ForEach-Object { "  - $($_.DisplayName)" }) -join "`n"
        if ($items.Count -gt 12) { $names += "`n  ... and $($items.Count - 12) more" }
        if ([Windows.MessageBox]::Show("Make $($owner.Upn) the owner of $($items.Count) agent(s)?`n`n$names", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { & $script:ctx.Idle 'Cancelled.'; return }
        & $script:ctx.ReassignRows $items 'Assign owner'
    })
    $script:ui.BtnReset.Add_Click({ & $script:ctx.ResetFilters; & $script:ctx.Refilter; & $script:ctx.Idle 'Filters reset. Showing all agents.' })
    $script:ui.BtnSelectVisible.Add_Click({ & $script:ctx.BulkChange { foreach ($r in $script:ctx.View) { $r.Checked = $true } } })
    $script:ui.BtnClearSel.Add_Click({ & $script:ctx.BulkChange { foreach ($r in $script:ctx.Rows) { $r.Checked = $false } } })
    $script:ui.HeaderCheck.Add_Click({
        $on = [bool]$script:ui.HeaderCheck.IsChecked
        & $script:ctx.BulkChange { foreach ($r in $script:ctx.View) { $r.Checked = $on } }
    })


    $script:ui.BtnBlock.Add_Click({   & $script:ctx.Apply 'Block'   @($script:ctx.Rows | Where-Object { $_.Checked -and -not $_.IsBlocked }) })
    $script:ui.BtnUnblock.Add_Click({ & $script:ctx.Apply 'Unblock' @($script:ctx.Rows | Where-Object { $_.Checked -and $_.IsBlocked }) })

    $script:ui.BtnUndo.Add_Click({
        $done = @($script:ctx.LastRun | Where-Object { $_.Result -eq 'Done' })
        if ($done.Count -gt 0 -and $done[0].Action -eq 'restrict') {
            if ([Windows.MessageBox]::Show("Restore the previous access of $($done.Count) agent(s)?", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            & $script:ctx.NewLogPath 'access-undo'
            $recs = @(Invoke-AccessRestore -Records $done -PassThru)
            foreach ($rec in @($recs | Where-Object { $_.Result -eq 'Done' })) {
                $row = $script:ctx.RowById[[string]$rec.Id]
                if ($row) { $row.Package.availableTo = $rec.RestoredTo; $row.Availability = Get-AccessLabel $rec.RestoredTo }
            }
            $script:ctx.LastRun = @()
            if ($null -ne $script:ctx.AccessSet) { & $script:ctx.RunAccess } else { & $script:ctx.Refilter }
            & $script:ctx.Idle ("Restored access for {0} agent(s)." -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count)
            return
        }
        $perm = @($done | Where-Object { $_.Action -in 'revokemcpscope', 'grantmcpscope', 'revokemcpinherit', 'grantmcpinherit' })
        if ($perm.Count -gt 0) {
            $blocks = @($done | Where-Object { $_.Action -in 'blockmcp', 'unblockmcp' })
            $ask = "Put back the MCP permissions the last run changed: $($perm.Count) scope change(s)$(if ($blocks.Count) { " and $($blocks.Count) Conditional Access block change(s)" })?"
            if ([Windows.MessageBox]::Show($ask, 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            $back = @(ConvertTo-McpPermissionUndoChanges $perm)
            try {
                foreach ($s in @(Get-McpPlanScopes $back) + @(if ($blocks.Count) { 'Policy.ReadWrite.ConditionalAccess' })) {
                    if (-not (Test-GraphScope $s)) { & $script:ctx.Busy "Granting $s`: finish the sign-in window..."; Request-GraphScope $s }
                }
            } catch { & $script:ctx.Idle 'Sign-in failed.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Undo last run', 'OK', 'Error'); return }
            & $script:ctx.NewLogPath 'mcp-permission-undo'
            & $script:ctx.Busy 'Restoring the MCP permissions...'
            $recs = @(Invoke-McpPermissionChange -Changes $back -PassThru)
            if ($blocks.Count) { $recs += @(Invoke-McpBlockChange -Items @(ConvertTo-McpUndoItems $blocks) -PassThru) }
            $script:ctx.LastRun = @()
            if ($script:shell -and $script:shell.Pages['tools']) { $script:shell.Pages['tools'].Loaded = $false }
            & $script:ctx.Refilter
            & $script:ctx.Idle ("MCP permissions restored: {0} change(s), {1} failed. Log: {2}" -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count, @($recs | Where-Object { $_.Result -eq 'Failed' }).Count, $script:OutFile)
            return
        }
        if ($done.Count -gt 0 -and $done[0].Action -in 'blockmcp', 'unblockmcp') {
            if ([Windows.MessageBox]::Show("Put $($done.Count) agent and MCP server pair(s) back the way they were before (blocked, report-only or not blocked)?", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            try { if (-not (Test-GraphScope 'Policy.ReadWrite.ConditionalAccess')) { & $script:ctx.Busy 'Granting write access to Conditional Access: finish the sign-in window...'; Request-GraphScope 'Policy.ReadWrite.ConditionalAccess' } }
            catch { & $script:ctx.Idle 'Sign-in failed.'; [void][Windows.MessageBox]::Show($_.Exception.Message, 'Undo last run', 'OK', 'Error'); return }
            & $script:ctx.NewLogPath 'mcp-undo'
            & $script:ctx.Busy 'Restoring the MCP blocks...'
            $recs = @(Invoke-McpBlockChange -Items @(ConvertTo-McpUndoItems $done) -PassThru)
            $script:ctx.LastRun = @()
            & $script:ctx.Refilter
            & $script:ctx.Idle ("MCP blocks restored for {0} pair(s), {1} failed. Log: {2}" -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count, @($recs | Where-Object { $_.Result -eq 'Failed' }).Count, $script:OutFile)
            return
        }
        if ($done.Count -gt 0 -and $done[0].Action -eq 'confirmcompromised') {
            $note = Get-DismissNote $done
            $ask = "Dismiss the compromised flag of $($done.Count) agent$(if ($done.Count -ne 1) { 's' }) in Microsoft Entra?" + $(if ($note) { "`n`n$note" } else { '' })
            if ([Windows.MessageBox]::Show($ask, 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            & $script:ctx.NewLogPath 'compromise-undo'
            $recs = @(Invoke-AgentRiskDismiss -Records $done -WaitSeconds 0 -PassThru)
            $script:ctx.LastRun = @()
            & $script:ctx.Refilter
            & $script:ctx.Idle ("Dismissal accepted for {0} agent(s), {1} had no Entra risk to dismiss. Entra shows it within a few minutes." -f @($recs | Where-Object { $_.Result -eq 'Done' }).Count, @($recs | Where-Object { $_.Result -eq 'Skipped' }).Count)
            return
        }
        if ($done.Count -gt 0 -and $done[0].Action -in 'addsponsor', 'addowner') {
            if ([Windows.MessageBox]::Show("Remove the sponsor or owner added to $($done.Count) agent identit$(if ($done.Count -eq 1) { 'y' } else { 'ies' })?", 'Confirm the action', 'YesNo', 'Question', 'No') -ne 'Yes') { return }
            & $script:ctx.NewLogPath 'accountability-undo'
            Invoke-AccountabilityRemove -Records $done
            $script:ctx.LastRun = @()
            & $script:ctx.Refilter
            & $script:ctx.Idle 'Removed the sponsors and owners that were added.'
            return
        }
        $back = @($done | ForEach-Object { $script:ctx.RowById[[string]$_.Id] } | Where-Object { $_ })
        if ($back.Count -eq 0) { return }
        $verb = if ($done[0].Action -eq 'block') { 'Unblock' } else { 'Block' }
        & $script:ctx.Apply $verb $back
    })

    $script:ui.BtnExport.Add_Click({
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'; $dlg.FileName = 'agents.csv'
        if (-not $dlg.ShowDialog()) { return }
        $out = @($script:ctx.View | Select-Object Name, Status, Kind, Platform, Publisher, Owner, Availability, ToolCount, Mcp, SharedCount, Channels, Modified, LastActivity, Idle, Risk, Alerts, Detections, Why,
                                                  @{ n = 'RiskIndicators'; e = { $_.Indicators } }, EntraRisk, Id)
        Export-Rows -Rows $out -Path $dlg.FileName
        & $script:ctx.Idle "Exported $($out.Count) rows to $($dlg.FileName)"
    })

    Initialize-Shell

    $script:ctx.Account = { $c = Get-MgContext; $script:ui.Account.Text = if ($c) { "$($c.Account)   |   tenant $($c.TenantId)" } else { '' } }
    & $script:ctx.Account
    $script:ctx
}

# When blocking, drop agents that are already blocked; when unblocking, keep only the blocked ones.
function Select-ActionTargets {
    param([object[]]$Packages, [string]$Action)
    switch ($Action) {
        'block'   { @($Packages | Where-Object { -not $_.isBlocked }) }
        'unblock' { @($Packages | Where-Object { $_.isBlocked }) }
        default   { @($Packages) }
    }
}

function Show-Console {
    if (($null -ne $IsWindows -and -not $IsWindows) -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        throw '-Gui needs Windows and a single-threaded apartment. Start it with: pwsh -STA -File .\Agent365-Bulk-Actions.ps1 -Gui'
    }
    $null = New-ConsoleWindow
    $script:ctx.Window.Add_ContentRendered({ if (-not $script:ctx.Loaded) { $script:ctx.Loaded = $true; & $script:ctx.Load } })
    [void]$script:ctx.Window.ShowDialog()
}

if ($script:LoadOnly) { return }

switch ($PSCmdlet.ParameterSetName) {
    'Gui' { Show-Console }
    'List' {
        if ($RiskIndicators) {
            $pk = @(Get-Packages)
            Write-Host 'Reading risk indicators from Microsoft Defender...' -ForegroundColor DarkGray
            $rows = @(Get-RiskIndicatorRows -Packages $pk -Nodes @(Get-AgentRiskIndicators))
            $detections = $null
            if (Test-GraphScope 'IdentityRiskEvent.Read.All') {
                Write-Host 'Reading risk detections from Microsoft Entra ID Protection...' -ForegroundColor DarkGray
                try {
                    $detections = @(Get-AgentRiskDetections)
                    $users = try { Get-AgentUserIdsByIdentity } catch { @{} }
                    $rows = @(Add-RiskDetectionRows -Rows $rows -Packages $pk -Detections $detections -UsersByIdentity $users)
                } catch { Write-Warning ('Entra risk detections could not be read: {0}' -f $_.Exception.Message) }
            }
            if (-not $rows.Count) { Write-Host 'Defender has assessed no agent, and Entra has no risk detection for one. Defender assesses risk indicators with Microsoft 365 E7, or Agent 365, and security for AI agents enabled.' -ForegroundColor Yellow; break }
            $assessed = @($rows | Where-Object { $_.Assessed })
            Write-Host ("`nRisk indicators from Microsoft Defender, {0} agent(s) assessed:" -f $assessed.Count) -ForegroundColor Cyan
            Get-RiskIndicatorSummary $assessed | Format-Table -AutoSize | Out-Host
            if ($null -ne $detections) {
                Write-Host ("Risk detections from Microsoft Entra ID Protection, last 90 days: {0}" -f $detections.Count) -ForegroundColor Cyan
                if ($detections.Count) { Get-RiskDetectionSummary $detections | Select-Object Detection, Count, @{ n = 'still at risk'; e = { $_.AtRisk } }, Identities | Format-Table -AutoSize | Out-Host }
            } else { Write-Host "`nEntra ID Protection's risk detections need the IdentityRiskEvent.Read.All permission and a role such as Security Reader. Run -SignIn once to add it." -ForegroundColor DarkGray }
            $notable = Select-NotableRiskRows $rows
            foreach ($r in $notable) {
                Write-Host ('{0}{1}' -f $r.Agent, $(if ($r.Platform) { "  ($($r.Platform))" } else { '' })) -ForegroundColor White
                if ($r.Indicators.Count) { Write-Host ('  Defender: {0}' -f ($r.Indicators -join '; ')) }
                if (@($r.Detections | Where-Object { $_ }).Count) { Write-Host ('  Entra:    {0}' -f (Format-RiskDetections $r.Detections)) }
            }
            if ($rows.Count -gt $notable.Count) { Write-Host ('{0} more agent(s) carry no indicator, or only "Published agent", and no Entra detection. -OutFile lists every agent.' -f ($rows.Count - $notable.Count)) -ForegroundColor DarkGray }
            Write-Host 'Defender combines its indicators into a risk level using severities that are not in the data, so the level is not shown. Microsoft describes them at https://learn.microsoft.com/defender-xdr/security-for-ai/ai-agent-risk-assessment' -ForegroundColor DarkGray
            Export-ActionLog -Records @($rows | Select-Object Agent, @{ n = 'CatalogIds'; e = { $_.Ids -join '; ' } }, Platform, @{ n = 'Indicators'; e = { $_.Indicators -join '; ' } }, Notable, ActiveThreat,
                                                              @{ n = 'EntraDetections'; e = { Format-RiskDetections $_.Detections } }, @{ n = 'EntraAtRisk'; e = { [bool]$_.AtRisk } })
            break
        }
        Get-Packages -AgentsOnly:$AgentsOnly |
            Select-Object displayName, id, isBlocked,
                          @{ n = 'hosts'; e = { ($_.supportedHosts) -join ',' } }, type |
            Sort-Object isBlocked, displayName |
            Format-Table -AutoSize
    }
    'Detail' {
        $pkg = @(Resolve-Packages $Detail)[0]
        Write-Host ("Reading {0}..." -f $pkg.displayName) -ForegroundColor DarkGray
        $det = Get-AgentDetail -Package $pkg
        Show-AgentDetail -Detail $det
        if ($OutFile) { $det | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8; Write-Host "Saved: $OutFile" -ForegroundColor Cyan }
    }
    'CaCheck' {
        $ForAgent = ConvertTo-NameList $ForAgent
        if ($AllAgents -and $ForAgent) { throw 'Use -AllAgents or -ForAgent, not both.' }
        $pk = @(Get-Packages)
        if ($AllAgents) { $targets = $pk }
        elseif ($ForAgent) { $targets = @(Resolve-Packages $ForAgent -Catalog $pk) }
        else {
            Write-Host 'Finding risky agents in Defender and in Entra ID Protection...' -ForegroundColor DarkGray
            $defender = @(Get-RiskyPackages -Days 30 -MinAlerts 1 -MinSeverity $MinSeverity -Source Both -Packages $pk)
            $entraIds = @(Get-EntraRiskyAgentIds)
            $entra = @($pk | Where-Object { $_.agentIdentityId -and ($entraIds -contains [string]$_.agentIdentityId) })
            $targets = @(@($defender) + @($entra) | Group-Object -Property id | ForEach-Object { $_.Group[0] })
        }
        if ($AgentsOnly) { $targets = @($targets | Where-Object { @($_.supportedHosts) -contains 'Copilot' }) }
        if ($targets.Count -eq 0) { Write-Host $(if ($AllAgents) { 'No agents found.' } else { 'No risky agent found. Use -AllAgents for every agent, or -ForAgent <name> for chosen agents.' }) -ForegroundColor Yellow; break }
        Write-Host ("Checking {0} agent(s) against What If and their real sign-ins..." -f $targets.Count) -ForegroundColor DarkGray
        $report = Get-AgentCaReport -Packages $targets -OnProgress { param($m) Write-Host $m -ForegroundColor DarkGray } -WithUnlistedAgentUsers:$AllAgents
        $rows = @($report.Rows)
        Write-Host ("`n{0}: {1}." -f (Format-CaAgentCount $rows), (Format-CaVerdictCounts $rows)) -ForegroundColor Cyan
        Write-Host ("{0} of {1} Conditional Access policies target agent identities and {2} target agent users." -f $report.AgentPolicies, $report.PolicyCount, $report.AgentUserPolicies) -ForegroundColor DarkGray
        $ordered = Get-CaRowsWorstFirst $rows
        $columns = @(@{ n = 'agent'; e = { $_.Agent } }, @{ n = 'type'; e = { $_.AgentType } }, @{ n = 'Entra risk'; e = { $_.EntraRisk } }, @{ n = 'blocked now (as itself)'; e = { $_.BlockedNowText } }, @{ n = 'verdict'; e = { $_.Overall } },
                     @{ n = 'as itself'; e = { $_.AsItselfCell } }, @{ n = 'own user account'; e = { $_.OwnAccountCell } }, @{ n = 'for a user'; e = { $_.ForUserCell } }, @{ n = 'signed in (30 days)'; e = { $_.FlowsUsed } })
        if ($AllAgents) {
            Write-Host "`nBy coverage:" -ForegroundColor Cyan
            Get-AgentCaGroups $rows | Select-Object @{ n = 'verdict'; e = { $_.Verdict } }, @{ n = 'agents'; e = { $_.Agents } }, @{ n = 'blocked now'; e = { $_.BlockedNow } }, @{ n = 'covered by'; e = { $_.CoveredBy } } | Format-Table -AutoSize -Wrap | Out-Host
        }
        $ordered | Select-Object $columns | Format-Table -AutoSize -Wrap | Out-Host
        if (-not $AllAgents) { foreach ($r in $ordered) { Write-Host $r.Agent -ForegroundColor Cyan; foreach ($f in @($r.Flows)) { Write-Host ("  {0}: {1}" -f $f.Flow, $f.Text) } } }
        Write-Host "`nAcross the tenant:" -ForegroundColor Cyan
        foreach ($f in @($report.Findings)) { Write-Host ("  {0}: {1}" -f $f.Level, $f.Finding) -ForegroundColor $(switch ($f.Level) { 'Problem' { 'Red' } 'Warning' { 'Yellow' } default { 'DarkGray' } }) }
        foreach ($gap in @($report.Gaps)) { if ($gap) { Write-Warning "Could not read $gap" } }
        Export-ActionLog -Records @($rows | ForEach-Object {
            [pscustomobject]@{ Agent = $_.Agent; Type = $_.AgentType; Id = $_.Id; IdentityId = $_.IdentityId; EntraRisk = $_.EntraRisk; Verdict = $_.Overall; Detail = $_.Meaning; BlockedNow = $_.BlockedNow; AsItself = $_.AsItself; OwnUserAccount = $_.OwnAccount; ForAUser = $_.ForUser; SignedIn = $_.FlowsUsed; TokensAfterRisk = $_.TokensAfterRisk; SettingsVerdict = $_.Kind; CoveredBy = (Get-AgentCaCovering $_)
                               PoliciesThatApply = (@($_.Policies | Where-Object { $_.Applies -eq 'Yes' } | ForEach-Object { '{0} [{1}{2}]' -f $_.Policy, $_.State, $(if ($_.NoEffect) { ', protects no resources' } else { '' }) }) -join '; ') } })
    }
    'AgentUsers' {
        $ForAgent = ConvertTo-NameList $ForAgent
        $pk = @(Get-Packages)
        $only = @(if ($ForAgent) { Resolve-Packages $ForAgent -Catalog $pk | ForEach-Object { $_.id } })
        $report = Get-AgentUsersReport -Packages $pk -OnlyIds $only -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        $inPeriod = @(Select-AgentUserRows -Rows $report.Rows -Days $UserDays)
        if ($inPeriod.Count -eq 0) { Write-Host ("No user interacted with {0} in the last {1} days." -f $(if ($ForAgent) { 'those agents' } else { 'an agent' }), $UserDays) -ForegroundColor Yellow; break }
        $rows = @(Select-AgentUserRows -Rows $report.Rows -Days $UserDays -UnlicensedOnly:$Unlicensed)
        $s = Get-AgentUserSummary $inPeriod
        Write-Host ("`nLast {0} days: {1} user(s) interacted with {2} agent(s), {3} interaction(s). {4} user(s) have no Agent 365 or E7 license." -f $UserDays, $s.Users, $s.Agents, $s.Interactions, $s.Unlicensed) -ForegroundColor Cyan
        if ($s.OtherAccounts) { Write-Host ("{0} account(s) are not directory users (agent identities or deleted accounts) and need no license." -f $s.OtherAccounts) -ForegroundColor DarkGray }
        if ($rows.Count) {
            Write-Host "`nBy agent:" -ForegroundColor Cyan
            Get-AgentUserByAgent $rows | Select-Object @{ n = 'agent'; e = { $_.Agent } }, @{ n = 'users'; e = { $_.Users } }, @{ n = 'interactions'; e = { $_.Interactions } }, @{ n = 'users without license'; e = { $_.Unlicensed } } | Format-Table -AutoSize -Wrap | Out-Host
            Write-Host 'By user:' -ForegroundColor Cyan
            $rows | Select-Object @{ n = 'agent'; e = { $_.Agent } }, @{ n = 'user'; e = { $_.User } }, @{ n = 'interactions'; e = { $_.Interactions } },
                @{ n = 'Agent 365 or E7'; e = { $_.License } }, @{ n = 'last'; e = { if ($_.Last) { $_.Last.ToString('yyyy-MM-dd') } } } | Format-Table -AutoSize -Wrap | Out-Host
        } else { Write-Host 'Every user who interacted with an agent in this period has an Agent 365 or E7 license.' -ForegroundColor Green }
        if ($s.Unlicensed) { Write-Warning ("Without an Agent 365 or E7 license: {0}" -f ($s.UnlicensedNames -join '; ')) }
        Write-Host 'Interactions are the ones the audit trail ties to a user and to a catalog agent; Defender keeps about 30 days. A license counts unless its Agent 365 plan is turned off.' -ForegroundColor DarkGray
        Export-ActionLog -Records @($rows | ForEach-Object {
            [pscustomobject]@{ Agent = $_.Agent; AgentId = $_.AgentId; User = $_.User; Account = $_.Upn; Type = $_.Kind; Interactions = $_.Interactions; Last7Days = $_.N7; Last14Days = $_.N14; Last30Days = $_.N30
                               LastInteraction = $(if ($_.Last) { $_.Last.ToString('o') } else { '' }); Licensed = $_.Licensed; License = $_.License; Licenses = $_.LicenseDetail } })
    }
    'PolicyHits' {
        $ForAgent = ConvertTo-NameList $ForAgent
        $pk = @(Get-Packages)
        $wanted = @(if ($ForAgent) { Resolve-Packages $ForAgent -Catalog $pk })
        $report = Get-AgentPolicyHitsReport -Packages $pk -OnlyIds @($wanted | ForEach-Object { $_.id }) -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        if ($report.Note) { Write-Warning $report.Note }
        $inPeriod = @(Select-PolicyHitRows -Rows $report.Rows -Days $HitDays)
        $s = Get-PolicyHitSummary $inPeriod
        $tenant = Get-PolicyHitSummary @(Select-PolicyHitRows -Rows $report.AllRows -Days $HitDays)
        $quiet = @($wanted | Where-Object { $id = [string]$_.id; -not @($inPeriod | Where-Object { $_.AgentId -eq $id }).Count } | ForEach-Object { $_.displayName })
        if ($inPeriod.Count -eq 0) {
            Write-Host ("No DLP match or DLP or Insider Risk alert in the last {0} days{1}." -f $HitDays, $(if ($ForAgent) { ' for those agents' } else { '' })) -ForegroundColor Yellow
            if ($ForAgent -and $tenant.Total) { Write-Host ("Across the whole tenant in this period there are {0} hit(s), {1} of them naming only a person, which cannot be assigned to an agent." -f $tenant.Total, $tenant.Unattributed) -ForegroundColor DarkGray }
            break
        }
        Write-Host ("`nLast {0} days: {1} hit(s) on {2} agent(s): {3} DLP rule match(es), {4} DLP alert(s), {5} Insider Risk alert(s)." -f $HitDays, ($s.Total - $s.Unattributed), $s.Agents, $s.DlpMatches, $s.DlpAlerts, $s.InsiderRisk) -ForegroundColor Cyan
        if ($quiet.Count) { Write-Host ("No hits for: {0}." -f ($quiet -join ', ')) -ForegroundColor Cyan }
        Write-Host ("Across the whole tenant: {0} hit(s), {1} tied to an agent and {2} naming only a person{3}." -f $tenant.Total, ($tenant.Total - $tenant.Unattributed), $tenant.Unattributed, $(if ($ForAgent) { ', which cannot be assigned to the chosen agents' } else { '' })) -ForegroundColor DarkGray
        $tied = @(Select-PolicyHitRows -Rows $report.Rows -Days $HitDays -AttributedOnly)
        if ($tied.Count) {
            Write-Host "`nBy agent:" -ForegroundColor Cyan
            Get-PolicyHitsByAgent $tied | Select-Object @{ n = 'agent'; e = { $_.Agent } }, @{ n = 'DLP matches'; e = { $_.DlpMatches } }, @{ n = 'DLP alerts'; e = { $_.DlpAlerts } }, @{ n = 'Insider Risk alerts'; e = { $_.InsiderRisk } },
                @{ n = 'policies'; e = { $_.Policies } }, @{ n = 'last'; e = { Format-When $_.Last } } | Format-Table -AutoSize -Wrap | Out-Host
            Write-Host "`nWhat fired:" -ForegroundColor Cyan
            foreach ($g in @($tied | Group-Object AgentId)) {
                Write-Host @($g.Group)[0].Agent -ForegroundColor White
                foreach ($r in @($g.Group)) { Format-PolicyHitLines $r | ForEach-Object { Write-Host $_ } }
            }
        } else {
            Write-Host 'No hit in this period could be tied to an agent.' -ForegroundColor Yellow
            if ($s.Unattributed -and -not $IncludeUnattributed) { Write-Host ("Add -IncludeUnattributed to list the {0} hit(s) that name only a person." -f $s.Unattributed) -ForegroundColor DarkGray }
        }
        if ($IncludeUnattributed -and $s.Unattributed) {
            Write-Host 'Hits that name only a person (not tied to an agent):' -ForegroundColor Cyan
            $loose = @($inPeriod | Where-Object { -not $_.AgentId } | Group-Object Source, Policy, Rule | ForEach-Object {
                $g = @($_.Group)
                [pscustomobject]@{ Source = $g[0].Source; Policy = $g[0].Policy; Rule = $g[0].Rule; Did = $g[0].Did; Where = $g[0].Where; AgentId = ''
                                   Item = (@($g | ForEach-Object { $_.Item } | Where-Object { $_ } | Get-Distinct | Select-Object -First 3) -join '; ')
                                   User = (@($g | ForEach-Object { $_.User } | Where-Object { $_ } | Get-Distinct | Select-Object -First 3) -join ', ')
                                   App = (@($g | ForEach-Object { $_.App } | Where-Object { $_ } | Get-Distinct) -join '; ')
                                   Hits = [int](@($g | ForEach-Object { $_.Hits }) | Measure-Object -Sum).Sum
                                   Last = (@($g | ForEach-Object { $_.Last } | Where-Object { $_ }) | Sort-Object -Descending | Select-Object -First 1) } } | Sort-Object Hits -Descending)
            foreach ($r in $loose) { Format-PolicyHitLines $r | ForEach-Object { Write-Host $_ } }
            Write-Host 'An application id that no agent in Defender''s inventory carries may belong to an agent Defender does not list. The item and the person can hint at the agent.' -ForegroundColor DarkGray
        }
        if ($s.InsiderRisk -eq 0) { Write-Host 'No Insider Risk alert in this period. Insider Risk alerts reach this tool through the Microsoft Graph alerts API; a risky-agents policy that raised none shows nothing here.' -ForegroundColor DarkGray }
        Write-Host 'This shows what fired, not which policies are configured for agents. Communication Compliance has no alert or event source here. A hit is tied to an agent through the application id it names or through an agent user account; the rest stays unattributed.' -ForegroundColor DarkGray
        Export-ActionLog -Records @($inPeriod | ForEach-Object {
            [pscustomobject]@{ Agent = $_.Agent; AgentId = $_.AgentId; ApplicationId = $_.App; TiedBy = $_.Tied; Source = $_.Source; Policy = $_.Policy; Rule = $_.Rule; WhatItDid = $_.Did; Actions = $_.Actions; Severity = $_.Severity
                               Where = $_.Where; Item = $_.Item; ItemPath = $_.ItemPath; Person = $_.User; Hits = $_.Hits; Last7Days = $_.N7; Last14Days = $_.N14; Last30Days = $_.N30
                               LastHit = $(if ($_.Last) { $_.Last.ToString('o') } else { '' }); Link = $_.Link } })
    }
    'McpAccess' {
        $ForAgent = ConvertTo-NameList $ForAgent
        $pk = @(Get-Packages)
        $only = @(if ($ForAgent) { Resolve-Packages $ForAgent -Catalog $pk | ForEach-Object { $_.id } })
        $report = Get-McpAccessReport -Packages $pk -OnlyIds $only -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        $all = @(Select-McpAccessRows -Rows $report.Rows -Days $McpDays)
        $rows = @(Select-McpAccessRows -Rows $report.Rows -Days $McpDays -Show $(if ($Unused) { 'Unused' } else { 'All' }))
        $s = Get-McpAccessSummary -Rows $all -Days $McpDays
        if ($all.Count -eq 0) { Write-Host ("No MCP permission, MCP server set-up or MCP tool call found{0}." -f $(if ($ForAgent) { ' for those agents' } else { '' })) -ForegroundColor Yellow; break }
        Write-Host ("`nLast {0} days: {1} MCP server(s) across {2} agent(s). {3} agent and server pair(s) hold a permission: {4} used, {5} not used. {6} tool call(s). {7} pair(s) blocked by Conditional Access, {8} in report-only." -f
            $McpDays, $s.Servers, $s.Agents, $s.Granted, $s.GrantedUsed, $s.Unused, $s.Calls, $s.Blocked, $s.ReportOnly) -ForegroundColor Cyan
        if ($s.Others) { Write-Host ("{0} blueprint(s) or application(s) that are not catalog agents also hold MCP permissions; they are listed with their kind." -f $s.Others) -ForegroundColor Yellow }
        Write-Host "`nBy server:" -ForegroundColor Cyan
        Get-McpAccessByServer -Rows $all -Days $McpDays | Select-Object @{ n = 'server'; e = { $_.Server } }, @{ n = 'agents with permission'; e = { $_.WithPermission } }, @{ n = 'set up'; e = { $_.SetUp } },
            @{ n = 'agents that called it'; e = { $_.Called } }, @{ n = 'calls'; e = { $_.Calls } }, @{ n = 'blocked'; e = { $_.Blocked } } | Format-Table -AutoSize | Out-Host
        if ($rows.Count) {
            Write-Host $(if ($Unused) { 'Permissions with no call in this period:' } else { 'By agent:' }) -ForegroundColor Cyan
            $rows | Select-Object @{ n = 'agent'; e = { $_.Agent } }, @{ n = 'server'; e = { $_.Server } }, @{ n = 'permission'; e = { $_.Permission } }, @{ n = 'set up'; e = { if ($_.Declared) { 'Yes' } else { '' } } },
                @{ n = 'calls'; e = { $_.Calls } }, @{ n = 'last call'; e = { if ($_.LastCall) { ([datetime]$_.LastCall).ToString('yyyy-MM-dd') } } }, @{ n = 'block'; e = { $_.Block } }, @{ n = 'note'; e = { $_.Note } } | Format-Table -AutoSize -Wrap | Out-Host
        } elseif ($Unused) { Write-Host 'Every MCP permission was used in this period.' -ForegroundColor Green }
        if ($s.Connectors) { Write-Host ("{0} agent(s) reach MCP servers through Power Platform connectors (Copilot Studio). Conditional Access for agents does not cover those; use a Power Platform data policy." -f $s.Connectors) -ForegroundColor DarkGray }
        Write-Host 'The Agent 365 Tools registry and its Block for every agent have no public API, so registry status is not shown. -BlockMcp <server> -ForAgent <agent> blocks one server for chosen agents with Conditional Access; add -Via Permission to remove the permission itself.' -ForegroundColor DarkGray
        Export-ActionLog -Records @($rows | ForEach-Object {
            [pscustomobject]@{ Agent = $_.Agent; AgentId = $_.AgentId; Kind = $_.Kind; Platform = $_.Platform; Server = $_.Server; EntraApplication = $_.ResourceAppId; Permission = $_.Permission
                               PermissionDetail = ($_.PermParts -join ' | '); SetUp = $_.Declared; SetUpAs = $_.DeclaredAs; Calls = $_.Calls; Last7Days = $_.Calls7; Last14Days = $_.Calls14; Last30Days = $_.Calls30
                               Connections = $_.Connects; Errors = $_.Errors; LastCall = $(if ($_.LastCall) { ([datetime]$_.LastCall).ToString('o') } else { '' }); Tools = $_.Tools; Through = $_.Via
                               Block = $_.Block; BlockDetail = $_.BlockText; BlockPolicies = $_.BlockPolicies; CannotBlockBecause = $_.CanBlock; Note = $_.Note } })
    }
    { $_ -in 'BlockMcp', 'UnblockMcp' } {
        $blocking = $_ -eq 'BlockMcp'
        $ForAgent = ConvertTo-NameList $ForAgent
        $servers = ConvertTo-NameList $(if ($blocking) { $BlockMcp } else { $UnblockMcp })
        $except = ConvertTo-NameList $ExceptMcp
        $allServers = $blocking -and $servers -contains 'All'
        $pk = @(Get-Packages)
        $targets = @(Resolve-Packages $ForAgent -Catalog $pk)
        $report = Get-McpAccessReport -Packages $pk -OnlyIds @($targets | ForEach-Object { $_.id }) -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        if ($Via -eq 'Permission') {
            $recs = @(Invoke-McpPermissionRun -Report $report -Catalog $pk -Targets $targets -Servers $servers -Except $except -Grant:(-not $blocking) -AllowOnly:$allServers `
                -GrantMissing:$GrantMissing -IncludeSharedBlueprint:$IncludeSharedBlueprint -FromBlueprintGrant:$FromBlueprintGrant -BlockMode $(if ($ReportOnly) { 'Report-only' } else { 'On' }))
            if ($RevokeSessions -and @($recs | Where-Object { $_.Result -eq 'Done' }).Count) { Invoke-SessionRevokeAfter -Records $recs -Packages $targets }
            break
        }
        if ($allServers) {
            $skip = @($except | ForEach-Object { ConvertTo-McpRequestKey $_ })
            $servers = @($report.ServerApps.Keys | Where-Object { $skip -notcontains $_ } | Sort-Object)
            if ($servers -contains 'agenttools') {
                foreach ($r in @($report.Rows | Where-Object { $skip -contains $_.ServerKey -and $_.Shared -and -not $_.OwnApp })) {
                    Write-Warning ("{0} reaches {1} only through the shared permission, and blocking Agent Tools covers it, so it loses {1} too. -Via Permission removes the other shared scopes and keeps this one." -f $r.Agent, $r.Server)
                }
            }
        }
        $rows = @(Resolve-McpBlockRows -Report $report -Packages $targets -Servers $servers)
        if ($rows.Count -eq 0) { Write-Host 'Nothing matches those agents and servers.' -ForegroundColor Yellow; break }
        $rows | Select-Object @{ n = 'agent'; e = { $_.Agent } }, @{ n = 'server'; e = { $_.Server } }, @{ n = 'permission'; e = { $_.Permission } }, @{ n = 'block now'; e = { $_.Block } },
            @{ n = 'cannot change because'; e = { $_.CanBlock } } | Format-Table -AutoSize -Wrap | Out-Host
        $mode = if (-not $blocking) { '' } elseif ($ReportOnly) { 'Report-only' } else { 'On' }
        $ready = @($rows | Where-Object { -not $_.CanBlock })
        if ($ready.Count -eq 0) { Write-Host 'None of them can be changed by this tool; the reasons are above.' -ForegroundColor Yellow; break }
        if ($blocking) {
            Write-Host ("Conditional Access will refuse {0} a token for these servers, for the agent identity and its agent user accounts{1}. It does not cover an agent acting on behalf of a signed-in person. -UnblockMcp or -Undo removes it." -f
                $(if (@($ready | ForEach-Object { $_.AgentId } | Get-Distinct).Count -eq 1) { 'this agent' } else { 'these agents' }), $(if ($ReportOnly) { ', in report-only mode, which blocks nothing and records what would have been blocked' } else { '' })) -ForegroundColor Yellow
            if (@($ready | Where-Object { $_.ServerKey -eq 'agenttools' }).Count) { Write-Warning 'Agent Tools (shared permission) covers every MCP server the shared permission reaches, so those agents lose all of them.' }
        }
        if (-not (Confirm-Batch -Count $ready.Count -Action $(if ($blocking) { 'block MCP access for' } else { 'remove the MCP block of' }))) { Write-Host 'Cancelled.'; break }
        $recs = @(Invoke-McpBlockChange -Items @($ready | ForEach-Object { ConvertTo-McpBlockItem -Row $_ -Target $mode }) -PassThru)
        if ($RevokeSessions -and $mode -eq 'On') { Invoke-SessionRevokeAfter -Records $recs -Packages $targets }
        elseif ($RevokeSessions) { Write-Host '-RevokeSessions applies to an enforced block only. Report-only blocks nothing, so no session was revoked.' -ForegroundColor DarkGray }
    }
    'BlockLocalAgent' {
        $BlockLocalAgent = ConvertTo-NameList $BlockLocalAgent; $ForDevice = ConvertTo-NameList $ForDevice
        Write-Host ("Finding {0} on {1}..." -f ($BlockLocalAgent -join ', '), ($ForDevice -join ', ')) -ForegroundColor DarkGray
        $data = Get-EndpointAiData -Days $EndpointDays -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        $found = @($data.Rows | Where-Object { $tool = $_.Tool; $dev = $_.Device; @($BlockLocalAgent | Where-Object { $tool -like $_ }).Count -and @($ForDevice | Where-Object { $dev -like $_ }).Count })
        if ($found.Count -eq 0) { Write-Host 'No matching AI tool was found on those devices. Run -EndpointAi to see what is there.' -ForegroundColor Yellow; break }
        $found | Select-Object @{ n = 'tool'; e = { $_.Tool } }, @{ n = 'device'; e = { $_.Device } }, @{ n = 'risk'; e = { $_.Risk } }, @{ n = 'blocked'; e = { $_.Blocked } },
            @{ n = 'files Defender would quarantine'; e = { (Get-LocalAgentBlockPaths $_) -join '; ' } }, @{ n = 'cannot block because'; e = { Test-LocalAgentBlockable $_ } } | Format-Table -AutoSize -Wrap | Out-Host
        $ready = @($found | Where-Object { -not (Test-LocalAgentBlockable $_) -and $_.Blocked -ne 'Blocked' })
        if ($ready.Count -eq 0) { Write-Host 'Nothing to block: each match is already blocked or cannot be blocked.' -ForegroundColor Yellow; break }
        foreach ($r in $ready) { $w = Get-LocalAgentBlockWarning $r; if ($w) { Write-Warning ("{0} on {1}: {2}" -f $r.Tool, $r.Device, $w) } }
        Write-Host ("Defender will stop and quarantine the files listed above on {0} device(s), only the ones named, each time they appear. Removing the block stops that, but files already quarantined stay quarantined until restored in Microsoft Defender." -f @($ready | ForEach-Object { $_.Device } | Get-Distinct).Count) -ForegroundColor Yellow
        if (-not (Confirm-Batch -Count $ready.Count -Action 'block (stop and quarantine)')) { Write-Host 'Cancelled.'; break }
        Invoke-LocalAgentBlock -Rows $ready
    }
    'UnblockLocalAgent' {
        $UnblockLocalAgent = ConvertTo-NameList $UnblockLocalAgent; $ForDevice = ConvertTo-NameList $ForDevice
        $blocks = Get-LocalAgentBlocks
        $rules = @($blocks.Values | Where-Object { $name = [string]$_.displayName; $hit = $false; foreach ($tl in $UnblockLocalAgent) { foreach ($dv in $ForDevice) { if ($name -like ('*block {0} on {1}' -f $tl, $dv)) { $hit = $true } } }; $hit })
        if ($rules.Count -eq 0) { Write-Host 'No block rule made by this tool matches those names.' -ForegroundColor Yellow; break }
        $rules | Select-Object @{ n = 'rule'; e = { $_.displayName } }, @{ n = 'id'; e = { $_.id } } | Format-Table -AutoSize | Out-Host
        if (-not (Confirm-Batch -Count $rules.Count -Action 'remove the block rule of')) { Write-Host 'Cancelled.'; break }
        Invoke-LocalAgentUnblock -Rules $rules
    }
    'EndpointAi' {
        $Sanctioned = ConvertTo-NameList $Sanctioned; $ForDevice = ConvertTo-NameList $ForDevice
        Write-Host ("Reading endpoint telemetry for the last {0} day(s)..." -f $EndpointDays) -ForegroundColor DarkGray
        $data = Get-EndpointAiData -Days $EndpointDays -Sanctioned $Sanctioned -OnStatus { param($m) Write-Host "  $m" -ForegroundColor DarkGray }
        $rows = @($data.Rows)
        if ($RiskyOnly) { $rows = @($rows | Where-Object { $_.Risk -in 'High', 'Medium' }) }
        if ($ForDevice) { $rows = @($rows | Where-Object { $name = $_.Device; @($ForDevice | Where-Object { $name -like $_ }).Count }) }
        $onboarded = [int]$data.Coverage['Onboarded']; $allDevices = [int](@($data.Coverage.Values) | Measure-Object -Sum).Sum
        Write-Host ("`n{0} AI tool(s) on {1} device(s): {2} high risk, {3} medium, {4} low or none. {5} found by Defender's own discovery." -f $rows.Count,
            @($rows | ForEach-Object { $_.Device } | Get-Distinct).Count, @($rows | Where-Object { $_.Risk -eq 'High' }).Count, @($rows | Where-Object { $_.Risk -eq 'Medium' }).Count,
            @($rows | Where-Object { $_.Risk -in 'Low', 'None' }).Count, @($rows | Where-Object { $_.Sources -like '*Defender discovery*' }).Count) -ForegroundColor Cyan
        Write-Host ("Coverage: {0} of {1} device(s) are onboarded to Defender for Endpoint. The others cannot be inspected, so a tool on them is not listed." -f $onboarded, $allDevices) -ForegroundColor DarkGray
        if ($ForDevice) {
            $evidenceRows = New-Object 'System.Collections.Generic.List[object]'
            foreach ($r in $rows) {
                Write-Host ("`n{0} on {1}: {2} risk" -f $r.Tool, $r.Device, $r.Risk) -ForegroundColor Cyan
                $lines = @(Get-EndpointAiDetailRows $r)
                $lines | Format-Table -AutoSize -Wrap | Out-Host
                foreach ($l in $lines) { $evidenceRows.Add([pscustomobject]@{ Tool = $r.Tool; Device = $r.Device; Section = $l.Section; Item = $l.Item; Info = $l.Info }) }
            }
            Export-ActionLog -Records $evidenceRows.ToArray()
        } else {
            if ($rows.Count) { Show-EndpointAiTable $rows }
            Write-Host 'Use -ForDevice <name> for the evidence behind each row. Prompts and credentials in command lines are hidden. Alerts name the device, not the process, so one counts against a tool only when it fired within 15 minutes of that tool running.' -ForegroundColor DarkGray
            Export-ActionLog -Records @($rows | Select-Object Tool, Vendor, Category, Device, User, Version, Status, Blocked, Risk, Why, Runs, Sources, FirstSeen, LastSeen)
        }
    }
    'AiActivity' {
        $pk = @(Get-Packages)
        Write-Host ("Searching the Purview audit log for the last {0} day(s). This can take a few minutes..." -f $AiDays) -ForegroundColor DarkGray
        $data = Get-AiActivityData -Days $AiDays -Packages $pk -OnWait { param($m) if ($m) { Write-Host "  $m" -ForegroundColor DarkGray } }
        $cutoff = (Get-Date).AddDays(-$AiDays)
        $acts = @($data.Activities | Where-Object { $_.Time -ge $cutoff -and $_.TitleId })
        if ($RiskyOnly) { $acts = @($acts | Where-Object { $_.Risk -ne 'None' }) }
        if ($ForAgent) {
            $ids = @(Resolve-Packages $ForAgent -Catalog $pk | ForEach-Object { $_.id })
            $mine = @($acts | Where-Object { $ids -contains $_.TitleId } | Sort-Object Time -Descending)
            foreach ($id in $ids) {
                $rows = @($mine | Where-Object { $_.TitleId -eq $id })
                Write-Host ("`n{0}: {1} event(s), {2} high, {3} medium" -f $data.Names[$id], $rows.Count, @($rows | Where-Object { $_.Risk -eq 'High' }).Count, @($rows | Where-Object { $_.Risk -eq 'Medium' }).Count) -ForegroundColor Cyan
                if ($rows.Count) { $rows | Select-Object Time, User, App, Kind, Risk, Summary, Signals | Format-Table -AutoSize -Wrap | Out-Host }
            }
            Export-ActionLog -Records @($mine | Select-Object Time, Agent, User, App, Kind, Risk, Summary, Signals, Detail, Tools, Files, Web, Model, Prompts, Responses, Conversation, RecordId)
        } else {
            $sum = @(Get-AiActivitySummary -Activities $acts -NameById $data.Names)
            Write-Host ("`n{0} agent(s) with AI activity; {1} with a high-risk signal, {2} with a medium one." -f $sum.Count, @($sum | Where-Object { $_.Risk -eq 'High' }).Count, @($sum | Where-Object { $_.Risk -eq 'Medium' }).Count) -ForegroundColor Cyan
            $sum | Select-Object Agent, Risk, Interactions, Users, High, Medium, LastActivity, TopSignals | Format-Table -AutoSize -Wrap | Out-Host
            if ($data.Unmapped) { Write-Host ("{0} event(s) belong to an agent that is not in the catalog (for example a Microsoft 365 Copilot agent) and are not listed." -f $data.Unmapped) -ForegroundColor DarkGray }
            Write-Host 'Use -ForAgent <name> to see the events of one agent. Risk levels here come from the audit signals, not from Insider Risk Management.' -ForegroundColor DarkGray
            Export-ActionLog -Records @($sum | Select-Object Agent, TitleId, Risk, Interactions, Responses, Users, High, Medium, LastActivity, TopSignals)
        }
    }
    'Inventory' {
        $pk = @(Get-Packages -AgentsOnly:$AgentsOnly)
        Write-Host ("Reading Defender agent records for {0} package(s)..." -f $pk.Count) -ForegroundColor DarkGray
        $indicatorMap = @{}
        try { foreach ($r in (Get-RiskIndicatorRows -Packages $pk -Nodes @(Get-AgentRiskIndicators))) { foreach ($id in $r.Ids) { $indicatorMap[$id.ToLowerInvariant()] = $r.Indicators -join '; ' } } }
        catch { Write-Warning ('Risk indicators could not be read, so that column is empty: {0}' -f $_.Exception.Message) }
        $rows = @(Get-InventoryRows -Packages $pk -InfoTable (Get-AgentInfoTable) -Deep:$Deep -WithPermissions:$WithPermissions -IndicatorMap $indicatorMap)
        Write-Host ("`n{0} agent(s): {1} shared by a creator, {2} org-published, {3} with declared tools, {4} using MCP servers, {5} blocked." -f
            $rows.Count, @($rows | Where-Object { $_.Kind -eq 'Shared by a creator' }).Count, @($rows | Where-Object { $_.Kind -eq 'Org-published' }).Count,
            @($rows | Where-Object { $_.ToolCount -gt 0 }).Count, @($rows | Where-Object { $_.McpServers }).Count, @($rows | Where-Object { $_.Status -eq 'Blocked' }).Count) -ForegroundColor Cyan
        $rows | Select-Object Name, Kind, Platform, Status, Owner, ToolCount, McpServers | Format-Table -AutoSize | Out-Host
        Export-ActionLog -Records $rows
    }
    'Policy' {
        if (-not (Test-Path -LiteralPath $Policy)) { throw "Policy file not found: $Policy" }
        $doc = Get-Content -Raw -LiteralPath $Policy | ConvertFrom-Json
        Write-Host ("Policy: {0} ({1} rule(s))" -f $(if ($doc.name) { $doc.name } else { $Policy }), @($doc.rules | Where-Object { $_ }).Count) -ForegroundColor Cyan
        Invoke-PolicyPlan -Plan @(Get-PolicyPlan -PolicyDoc $doc) -Apply:$Apply
    }
    'Snapshot' {
        $catalog = @(Get-Packages)
        if ($CompareTo) {
            if (-not (Test-Path -LiteralPath $CompareTo)) { throw "Snapshot not found: $CompareTo" }
            $old = Get-Content -Raw -LiteralPath $CompareTo | ConvertFrom-Json
            $changes = @(Compare-Snapshot -Old $old -Current $catalog)
            Write-Host ("`nChanges since {0}: {1}" -f $old.takenAt, $changes.Count) -ForegroundColor Cyan
            if ($changes.Count) { $changes | Sort-Object Change, Agent | Format-Table -AutoSize -Wrap | Out-Host }
            if ($OutFile) { Export-ActionLog -Records $changes }
        }
        Save-Snapshot -Path $Snapshot -Packages $catalog
        Write-Host ("Snapshot of {0} package(s) saved to {1}" -f $catalog.Count, $Snapshot) -ForegroundColor Cyan
    }
    'DeleteCandidates' {
        $c = @(Get-DeleteCandidates -MinDays $MinDaysBlocked -HistoryPaths $History -IncludeUnknown:$IncludeUnknown)
        Write-Host ("`n{0} blocked agent(s) have been blocked {1}+ days{2}." -f $c.Count, $MinDaysBlocked, $(if ($IncludeUnknown) { ' (or for an unknown time)' } else { '' })) -ForegroundColor Cyan
        if ($c.Count -eq 0) { break }
        $c | Format-Table -AutoSize | Out-Host
        Export-ActionLog -Records $c
        Write-Host 'This tool does not delete agents: the catalog API has no delete. Delete them in the admin center (Agents > All agents > Delete, then Deleted > Permanently delete).' -ForegroundColor Yellow
    }
    'Restrict' {
        $targets = @(Resolve-Packages $Restrict)
        $entities = @()
        if ($AvailableTo -eq 'Some' -and -not $OwnerOnly) {
            $entities = @(Resolve-AccessEntities -Users $AllowUsers -Groups $AllowGroups)
            if ($entities.Count -eq 0) { throw '-AvailableTo Some needs -AllowUsers, -AllowGroups or -OwnerOnly.' }
        }
        if ($AvailableTo -ne 'Some' -and ($AllowUsers -or $AllowGroups -or $OwnerOnly)) { Write-Warning '-AllowUsers, -AllowGroups and -OwnerOnly only apply with -AvailableTo Some; ignored.' }
        $want = (ConvertTo-AccessTarget $AvailableTo).Available
        $pending = @($targets | Where-Object { $_.availableTo -ne $want -or $AvailableTo -eq 'Some' })
        Write-Host ("{0} of {1} target(s) change to: {2}{3}" -f $pending.Count, $targets.Count, (Get-AccessLabel $want),
            $(if ($AvailableTo -eq 'Some') { if ($OwnerOnly) { ' (each agent''s owner)' } else { ' (' + (($entities | ForEach-Object { $_.Label }) -join '; ') + ')' } } else { '' })) -ForegroundColor Cyan
        $targets | Select-Object displayName, id, @{ n = 'availableNow'; e = { Get-AccessLabel $_.availableTo } }, isBlocked | Format-Table -AutoSize | Out-Host
        if (-not (Confirm-Batch -Count $pending.Count -Action 'restrict')) { Write-Host 'Cancelled.'; break }
        Invoke-AvailabilityChange -Packages $pending -To $AvailableTo -Entities $entities -OwnerOnly:$OwnerOnly -IncludeDeployment:$IncludeDeployment
    }
    'Accountability' {
        $report = Get-AccountabilityReport -Packages @(Get-Packages) -IncludeOwners:$IncludeOwners
        Write-Host ("`n{0} agent identities have what they need, {1} need attention. {2} agent(s) have no Entra identity and {3} could not be read." -f $report.OkCount, $report.Items.Count, $report.NoIdentity, $report.Unreadable) -ForegroundColor Cyan
        if ($report.Items.Count -eq 0) { break }
        Show-AccountabilityPreview -Items $report.Items
        $proposed = @($report.Items | Where-Object { $_.State -eq 'Proposed' })
        Write-Host ("{0} proposed, {1} flagged for review (add them with -AddSponsor <agent> -To <user>)." -f $proposed.Count, @($report.Items | Where-Object { $_.State -eq 'Needs review' }).Count) -ForegroundColor Cyan
        if ($Action -ne 'assign' -or $proposed.Count -eq 0) { Write-Host 'Add -Action assign to apply the proposals.' -ForegroundColor DarkGray; break }
        if (-not (Confirm-Batch -Count $proposed.Count -Action 'assign accountability for')) { Write-Host 'Cancelled.'; break }
        Invoke-AccountabilityAssign -Items $proposed
    }
    'AddSponsor' {
        $person = Get-UserInfo $To
        if (-not $person.Exists -or -not $person.Enabled) { throw "'$To' is not an existing, enabled user." }
        $targets = @(Resolve-Packages $AddSponsor)
        $noIdentity = @($targets | Where-Object { -not $_.agentIdentityId })
        if ($noIdentity.Count) { Write-Warning ("No Entra agent identity, skipped: {0}" -f (($noIdentity | ForEach-Object { $_.displayName }) -join '; ')) }
        $items = @($targets | Where-Object { $_.agentIdentityId } | ForEach-Object {
            [pscustomobject]@{ Id = $_.id; DisplayName = $_.displayName; IdentityId = $_.agentIdentityId; ProposedId = $person.Id; Proposed = $person.Upn; Source = 'Manual'
                               AddSponsor = -not $AsOwner; AddOwner = [bool]$AsOwner } })
        Write-Host ("{0} agent identit{1} will get {2} as {3}." -f $items.Count, $(if ($items.Count -eq 1) { 'y' } else { 'ies' }), $person.Upn, $(if ($AsOwner) { 'owner' } else { 'sponsor' })) -ForegroundColor Cyan
        if ($items.Count -eq 0) { break }
        if (-not (Confirm-Batch -Count $items.Count -Action 'add accountability for')) { Write-Host 'Cancelled.'; break }
        Invoke-AccountabilityAssign -Items $items
    }
    'SignIn' {
        $c = Get-MgContext
        Write-Host ("Signed in as {0} (tenant {1})." -f $c.Account, $c.TenantId) -ForegroundColor Green
        $missing = @($script:AllScopes | Where-Object { @($c.Scopes) -notcontains $_ })
        if ($missing.Count) { Write-Warning ("Not granted, so the modes that need them will ask again: {0}" -f ($missing -join ', ')) }
        if ((Get-SignInMethod) -eq 'devicecode') { Write-Host 'The session is saved for this Windows account. Later runs reuse it the same way, with a device code: a run asks for a new code only when this session has expired. A scheduled task cannot enter a code, so for scheduled runs sign in once with a window (-SignIn on a machine with a desktop).' -ForegroundColor Cyan }
        else { Write-Host 'The session is saved for this Windows account. Later runs, scheduled ones included, reuse it without a prompt until it expires or is revoked.' -ForegroundColor Cyan }
    }
    'Compromise' {
        $targets = @(Resolve-Packages $ConfirmCompromised)
        $noIdentity = @($targets | Where-Object { -not $_.agentIdentityId })
        if ($noIdentity.Count) { Write-Warning ("No Entra agent identity, skipped: {0}" -f (($noIdentity | ForEach-Object { $_.displayName }) -join '; ')) }
        $withId = @($targets | Where-Object { $_.agentIdentityId })
        if ($withId.Count -eq 0) { break }
        $states = Get-AgentRiskStates @($withId | ForEach-Object { $_.agentIdentityId })
        Show-RiskPreview -Packages $withId -States $states
        $pending = @($withId | Where-Object { $s = $states[[string]$_.agentIdentityId]; -not $s -or $s.State -ne 'confirmedCompromised' })
        if ($pending.Count -eq 0) { Write-Host 'Every one is already confirmed as compromised.'; break }
        Write-Host ("{0} agent identit{1} will be confirmed as compromised. Entra sets the risk level to High, and a Conditional Access policy that blocks high agent risk then blocks them. -Undo or -DismissRisk clears it." -f
            $pending.Count, $(if ($pending.Count -eq 1) { 'y' } else { 'ies' })) -ForegroundColor Yellow
        if (-not (Confirm-Batch -Count $pending.Count -Action 'confirm as compromised')) { Write-Host 'Cancelled.'; break }
        $recs = @(Invoke-AgentRiskAction -Packages $withId -Action confirmCompromised -WaitSeconds $WaitSeconds -PassThru)
        if ($RevokeSessions) { Invoke-SessionRevokeAfter -Records $recs -Packages $withId }
    }
    'DismissRisk' {
        $targets = @(Resolve-Packages $DismissRisk)
        $noIdentity = @($targets | Where-Object { -not $_.agentIdentityId })
        if ($noIdentity.Count) { Write-Warning ("No Entra agent identity, skipped: {0}" -f (($noIdentity | ForEach-Object { $_.displayName }) -join '; ')) }
        $withId = @($targets | Where-Object { $_.agentIdentityId })
        if ($withId.Count -eq 0) { break }
        $states = Get-AgentRiskStates @($withId | ForEach-Object { $_.agentIdentityId })
        Show-RiskPreview -Packages $withId -States $states
        $pending = @($withId | Where-Object { $s = $states[[string]$_.agentIdentityId]; -not $s -or $s.State -in 'atRisk', 'confirmedCompromised' })
        if ($pending.Count -eq 0) { Write-Host 'None of them has an active risk to dismiss.'; break }
        if (-not (Confirm-Batch -Count $pending.Count -Action 'dismiss the Entra risk of')) { Write-Host 'Cancelled.'; break }
        Invoke-AgentRiskAction -Packages $withId -Action dismiss -WaitSeconds $WaitSeconds
    }
    'Ownerless' {
        $report = Get-OwnerReport -Packages @(Get-Packages)
        Write-Host ("`nShared agents: {0} have a valid owner, {1} need attention. {2} org-published and {3} ownerless Copilot Studio agent(s) cannot be reassigned through the API." -f
            $report.OkCount, $report.Items.Count, $report.OrgPublished, $report.NoOwner) -ForegroundColor Cyan
        if ($report.Items.Count -eq 0) { break }
        Show-OwnerPreview -Items $report.Items
        $proposed = @($report.Items | Where-Object { $_.State -eq 'Proposed' })
        $review = @($report.Items | Where-Object { $_.State -eq 'Needs review' })
        Write-Host ("{0} proposed, {1} flagged for review (no owner could be derived; assign manually with -Reassign <agent> -To <user>)." -f $proposed.Count, $review.Count) -ForegroundColor Cyan
        if ($Action -ne 'reassign' -or $proposed.Count -eq 0) { break }
        $items = @($proposed | ForEach-Object { $_ | Add-Member -NotePropertyName NewOwnerId -NotePropertyValue $_.ProposedId -Force -PassThru |
                                                   Add-Member -NotePropertyName NewOwnerUpn -NotePropertyValue $_.Proposed -Force -PassThru })
        if (-not (Confirm-Batch -Count $items.Count -Action 'reassign')) { Write-Host 'Cancelled.'; break }
        Invoke-OwnerReassign -Items $items
    }
    'Reassign' {
        $owner = Get-UserInfo $To
        if (-not $owner.Exists -or -not $owner.Enabled) { throw "'$To' is not an existing, enabled user." }
        $targets = @(Resolve-Packages $Reassign)
        $sendable = @($targets | Where-Object { Test-Reassignable $_ })
        $skipped = @($targets | Where-Object { $sendable -notcontains $_ })
        if ($skipped.Count) {
            Write-Warning ("Skipped (the service only reassigns Copilot Studio shared agents that already have an owner): {0}" -f (($skipped | ForEach-Object { "$($_.displayName) [$(Get-ReassignBlock $_)]" }) -join '; '))
        }
        $items = @($sendable | Where-Object { $_.ownerId -ne $owner.Id } | ForEach-Object {
            [pscustomobject]@{ Id = $_.id; DisplayName = $_.displayName; Platform = $_.platform; CurrentOwnerId = $_.ownerId; CurrentOwner = ''
                               State = 'Manual'; Reason = ''; Proposed = $owner.Upn; Source = 'Manual'; NewOwnerId = $owner.Id; NewOwnerUpn = $owner.Upn } })
        Write-Host ("{0} agent(s) will be assigned to {1}." -f $items.Count, $owner.Upn) -ForegroundColor Cyan
        if ($items.Count -eq 0) { break }
        Show-OwnerPreview -Items $items
        if (-not (Confirm-Batch -Count $items.Count -Action 'reassign')) { Write-Host 'Cancelled.'; break }
        Invoke-OwnerReassign -Items $items
    }
    'Undo' {
        if (-not (Test-Path -LiteralPath $Undo)) { throw "Log not found: $Undo" }
        $rows = if ($Undo -match '\.json$') { @(Get-Content -Raw -LiteralPath $Undo | ConvertFrom-Json) }
                else { @(Import-Csv -LiteralPath $Undo) }
        $byId = @{}
        foreach ($p in @(Get-Packages)) { if (-not $byId.ContainsKey([string]$p.id)) { $byId[[string]$p.id] = $p } }
        $rows = @(Select-UndoRows -Rows $rows -PackageById $byId)
        $changed = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'block', 'unblock' })
        $ownerChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -eq 'reassign' })
        $accessChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -eq 'restrict' })
        $accountChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'addsponsor', 'addowner' })
        $riskChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -eq 'confirmcompromised' })
        $blockRules = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -eq 'blocklocalagent' })
        $mcpChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'blockmcp', 'unblockmcp' })
        $permChanges = @($rows | Where-Object { $_.Result -eq 'Done' -and $_.Action -in 'revokemcpscope', 'grantmcpscope', 'revokemcpinherit', 'grantmcpinherit' })
        $permItems = @(Select-McpPermissionUndoChanges (ConvertTo-McpPermissionUndoChanges $permChanges))
        if ($permItems.Count -gt 0) {
            $permItems | Select-Object Agent, Server, @{ n = 'undo'; e = { if ($_.Change -eq 'Grant') { 'Add back' } else { 'Remove' } } }, Scope, @{ n = 'holder'; e = { $_.ClientName } },
                @{ n = 'change'; e = { if ($_.Via -eq 'inheritance') { $s = ConvertFrom-InheritPatternJson $_.SetPattern; 'Inheritance back to {0}{1}' -f $s.Kind, $(if ($s.Kind -eq 'enumerated') { " ($(@($s.Scopes).Count) scopes)" }) }
                                       elseif ($_.CreateScope) { 'Create the grant again' } else { 'Grant' } } } | Format-Table -AutoSize -Wrap | Out-Host
            if (Confirm-Batch -Count $permItems.Count -Action 'restore the MCP permissions of') { Invoke-McpPermissionChange -Changes $permItems }
        }
        $mcpItems = @(Select-McpUndoItems (ConvertTo-McpUndoItems $mcpChanges))
        if ($mcpItems.Count -gt 0) {
            $mcpItems | Select-Object Agent, Server, IdentityId, @{ n = 'agentUsers'; e = { @($_.AgentUserIds).Count } }, @{ n = 'restoreTo'; e = { if ($_.Target) { $_.Target } else { 'Not blocked' } } } | Format-Table -AutoSize | Out-Host
            if (Confirm-Batch -Count $mcpItems.Count -Action 'restore the MCP block state of') { Invoke-McpBlockChange -Items $mcpItems }
        }
        if ($accessChanges.Count -gt 0) {
            $accessChanges | Select-Object DisplayName, @{ n = 'now'; e = { Get-AccessLabel $_.NewAvailableTo } }, @{ n = 'restoreTo'; e = { Get-AccessLabel $_.WasAvailableTo } } | Format-Table -AutoSize | Out-Host
            if (Confirm-Batch -Count $accessChanges.Count -Action 'restore access for') { Invoke-AccessRestore -Records $accessChanges }
        }
        if ($accountChanges.Count -gt 0) {
            $accountChanges | Select-Object DisplayName, Action, User | Format-Table -AutoSize | Out-Host
            if (Confirm-Batch -Count $accountChanges.Count -Action 'remove accountability for') { Invoke-AccountabilityRemove -Records $accountChanges }
        }
        if ($blockRules.Count -gt 0) {
            $live = Get-LocalAgentBlocks
            foreach ($r in @($blockRules | Where-Object { -not $live.ContainsKey([string]$_.RuleId) })) { Write-Warning ("Undo leaves out rule {0}: this tool has no such block rule now." -f $r.RuleId) }
            $blockRules = @($blockRules | Where-Object { $live.ContainsKey([string]$_.RuleId) })
        }
        if ($blockRules.Count -gt 0) {
            $blockRules | Select-Object Tool, Device, RuleId | Format-Table -AutoSize | Out-Host
            Write-Warning 'Removing the rule stops further quarantines. Files Defender already quarantined stay quarantined until restored in Microsoft Defender.'
            if (Confirm-Batch -Count $blockRules.Count -Action 'remove the block rule of') {
                Invoke-LocalAgentUnblock -Rules @($blockRules | ForEach-Object { $live[[string]$_.RuleId] })
            }
        }
        if ($riskChanges.Count -gt 0) {
            $riskChanges | Select-Object DisplayName, @{ n = 'before'; e = { $_.WasRiskState } }, @{ n = 'now'; e = { $_.NowRiskState } } | Format-Table -AutoSize | Out-Host
            $note = Get-DismissNote $riskChanges
            if ($note) { Write-Warning $note }
            if (Confirm-Batch -Count $riskChanges.Count -Action 'dismiss the compromised flag of') { Invoke-AgentRiskDismiss -Records $riskChanges }
        }
        if ($ownerChanges.Count -gt 0) {
            Initialize-UserCache -Ids @($ownerChanges | ForEach-Object { $_.WasOwner })
            $back = foreach ($r in $ownerChanges) {
                $prev = Get-UserInfo $r.WasOwner
                if (-not $prev.Exists -or -not $prev.Enabled) { Write-Warning ('Cannot restore the owner of {0}: the previous owner no longer exists or is disabled.' -f $r.DisplayName); continue }
                [pscustomobject]@{ Id = $r.Id; DisplayName = $r.DisplayName; CurrentOwnerId = $r.NewOwner; NewOwnerId = $prev.Id; NewOwnerUpn = $prev.Upn; Source = 'Undo' }
            }
            $back = @($back)
            if ($back.Count -gt 0 -and (Confirm-Batch -Count $back.Count -Action 'reassign')) { Invoke-OwnerReassign -Items $back }
        }
        if ($changed.Count -eq 0) { if ($ownerChanges.Count -eq 0 -and $accessChanges.Count -eq 0 -and $accountChanges.Count -eq 0 -and $riskChanges.Count -eq 0 -and $blockRules.Count -eq 0 -and $mcpChanges.Count -eq 0 -and $permChanges.Count -eq 0) { Write-Host 'The log has no changes to undo.' }; break }
        $restore = @{ block = [System.Collections.Generic.List[object]]::new(); unblock = [System.Collections.Generic.List[object]]::new() }
        foreach ($r in $changed) {
            $pkg = $byId[[string]$r.Id]
            if (-not $pkg) { Write-Warning "Package $($r.Id) no longer exists; skipped."; continue }
            $wasBlocked = [string]$r.WasBlocked -eq 'True'
            $restore[$(if ($wasBlocked) { 'block' } else { 'unblock' })].Add($pkg)
        }
        Write-Host ("Undo restores {0} package(s) to their state before the logged run." -f ($restore.block.Count + $restore.unblock.Count)) -ForegroundColor Cyan
        foreach ($verb in 'block', 'unblock') {
            if ($restore[$verb].Count -eq 0) { continue }
            $restore[$verb] | Select-Object displayName, id, isBlocked | Format-Table -AutoSize | Out-Host
            if (-not (Confirm-Batch -Count $restore[$verb].Count -Action $verb)) { Write-Host 'Cancelled.'; continue }
            Invoke-PackageAction -Packages $restore[$verb] -Action $verb
        }
    }
    'FromCsv' {
        if (-not (Test-Path -LiteralPath $FromCsv)) { throw "File not found: $FromCsv" }
        $names = foreach ($row in Import-Csv -LiteralPath $FromCsv) {
            $v = foreach ($c in 'Id', 'DisplayName', 'Name', 'Package') { if ($row.$c) { $row.$c; break } }
            if ($v) { $v.Trim() }
        }
        if (-not $names) { throw "No Id or DisplayName values found in $FromCsv." }
        $targets = @(Resolve-Packages @($names))
        $pending = @($targets | Where-Object { [bool]$_.isBlocked -ne ($Action -eq 'block') })
        Write-Host ("{0} package(s) from the file{1}." -f $targets.Count,
            $(if ($Action -ne 'list') { "; $($pending.Count) need $Action" } else { '' })) -ForegroundColor Cyan
        $targets | Select-Object displayName, id, isBlocked | Format-Table -AutoSize | Out-Host
        if ($Action -eq 'list') { break }
        if (-not (Confirm-Batch -Count $pending.Count -Action $Action)) { Write-Host 'Cancelled.'; break }
        Invoke-PackageAction -Packages $targets -Action $Action
    }
    { $_ -in 'Block', 'Unblock' } {
        $verb = $_.ToLowerInvariant()
        $targets = @(Resolve-Packages $(if ($verb -eq 'block') { $Block } else { $Unblock }))
        $pending = @($targets | Where-Object { [bool]$_.isBlocked -ne ($verb -eq 'block') })
        Write-Host ("{0} of {1} target(s) need {2}." -f $pending.Count, $targets.Count, $verb) -ForegroundColor Cyan
        if ($Impact) { Show-ImpactPreview $targets } else { $targets | Select-Object displayName, id, isBlocked | Format-Table -AutoSize | Out-Host }
        if (-not (Confirm-Batch -Count $pending.Count -Action $verb)) { Write-Host 'Cancelled.'; break }
        $recs = @(Invoke-PackageAction -Packages $targets -Action $verb -PassThru)
        if ($RevokeSessions) { Invoke-SessionRevokeAfter -Records $recs -Packages $targets }
    }
    'Select'  {
        $catalog = @(Get-Packages -AgentsOnly:$AgentsOnly)
        if ($catalog.Count -eq 0) { throw 'No packages returned (check the Agent 365 license / permissions).' }
        $picked = Invoke-Picker -Packages $catalog -Title "Select agents to $Action (Ctrl/Shift for multiple), then OK"
        if ($Action -eq 'list') { $picked | Format-Table displayName, id, isBlocked -AutoSize }
        else { Invoke-PackageAction -Packages $picked -Action $Action }
    }
    'Stale'   {
        $matched = @(Get-StalePackages -Days $StaleDays -By $By -AgentsOnly:$AgentsOnly -IncludeNeverSeen:$IncludeNeverSeen)
        $matched = @(Select-ActionTargets $matched $Action)

        $basisText = if ($By -eq 'activity') {
            if ($IncludeNeverSeen) { 'no activity (incl. never-seen)' } else { 'reported but idle' }
        } else { 'not modified' }
        Write-Host ("`nAgents with {0} > {1} days: {2} match(es){3}." -f
            $basisText, $StaleDays, $matched.Count,
            $(if ($Action -ne 'list') { " needing $Action" } else { '' })) -ForegroundColor Cyan
        if ($matched.Count -eq 0) { break }
        Show-StalePreview -Packages $matched -Basis $By
        if ($Impact) { Show-ImpactPreview $matched }

        if ($Action -eq 'list') { break }        # preview only

        # -Pick lets you choose WHICH of the stale matches to act on (else act on all).
        if ($Pick) {
            $matched = @(Invoke-Picker -Packages $matched -Title "Stale agents to $Action - select which (Ctrl/Shift), then OK")
            if ($matched.Count -eq 0) { Write-Host 'Nothing selected.'; break }
        }

        if (-not (Confirm-Batch -Count $matched.Count -Action $Action -Implied:$Pick)) { Write-Host 'Cancelled.'; break }
        Invoke-PackageAction -Packages $matched -Action $Action
    }
    'Risky'   {
        $matched = @(Get-RiskyPackages -Days $RiskDays -MinAlerts $MinAlerts -MinSeverity $MinSeverity -AgentsOnly:$AgentsOnly -Source $RiskSource)
        $matched = @(Select-ActionTargets $matched $Action)

        Write-Host ("`nAgents with >= {0} risk signal(s) (source: {5}) at/above {1} severity in {2} days: {3} match(es){4}." -f
            $MinAlerts, $MinSeverity, $RiskDays, $matched.Count,
            $(if ($Action -ne 'list') { " needing $Action" } else { '' }), $RiskSource.ToLowerInvariant()) -ForegroundColor Cyan
        if ($matched.Count -eq 0) { break }
        Show-RiskyPreview -Packages $matched
        if ($Impact) { Show-ImpactPreview $matched }

        if ($Action -eq 'list') { break }

        if ($Pick) {
            $matched = @(Invoke-Picker -Packages $matched -Title "Risky agents to $Action - select which (Ctrl/Shift), then OK")
            if ($matched.Count -eq 0) { Write-Host 'Nothing selected.'; break }
        }
        if (-not (Confirm-Batch -Count $matched.Count -Action $Action -Implied:$Pick)) { Write-Host 'Cancelled.'; break }
        Invoke-PackageAction -Packages $matched -Action $Action
    }
}
