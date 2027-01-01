// Copyright (c) 2026 Ioannis Brant-Ioannidis
// SPDX-License-Identifier: MIT

using System.Collections.Frozen;

namespace Fbmcp.Auth;

/// <summary>
/// What a user may do in the suite, by name, and which role gives it. The APIs, the MCP servers and the portal's menu
/// all ask for one of these and never for a role, so what a role may do is written here and nowhere else.
/// </summary>
public static class Permissions
{
    /// <summary>Read the installation's data: rows, totals, boards' numbers. Nothing in it is about another user.</summary>
    public const string DataRead = "data.read";

    /// <summary>Keep boards, reports, filters and groups of one's own.</summary>
    public const string OwnManage = "own.manage";

    /// <summary>Work with the records of the portal's domain that the user may see: houses, hotels, schools.</summary>
    public const string RecordsUse = "records.use";

    /// <summary>Get a copy of everything about oneself, and delete one's own account.</summary>
    public const string AccountManage = "account.manage";

    /// <summary>Let other people work with records of one's own.</summary>
    public const string RecordsShare = "records.share";

    /// <summary>Ask the assistant.</summary>
    public const string AssistantUse = "assistant.use";

    /// <summary>Read how the installation runs: runs and their logs, alerts, incidents, traces.</summary>
    public const string OperationsRead = "operations.read";

    /// <summary>Find other users by name.</summary>
    public const string UsersSearch = "users.search";

    /// <summary>The daily work: start and stop runs, upload files, answer alerts, handle incidents, send a report.</summary>
    public const string OperationsManage = "operations.manage";

    /// <summary>Look at the houses of an owner who asked for help, for as long as the owner allows it. Nothing can be changed.</summary>
    public const string SupportUse = "support.use";

    /// <summary>Open the administration area and the administration MCP server.</summary>
    public const string AdministrationUse = "administration.use";

    /// <summary>Change workflows, their thresholds, rules and sources, and try a workflow out.</summary>
    public const string WorkflowsManage = "workflows.manage";

    /// <summary>Change agents, their workflows and their tokens.</summary>
    public const string AgentsManage = "agents.manage";

    /// <summary>Change what counts as unusual, and train or delete the models that find it.</summary>
    public const string DetectionManage = "detection.manage";

    /// <summary>Change how long the data of a workflow is kept.</summary>
    public const string HygieneManage = "hygiene.manage";

    /// <summary>Change when automatic reports are made.</summary>
    public const string ReportsSchedule = "reports.schedule";

    /// <summary>Change where alerts and incidents are sent, how they are set up, and delete an incident.</summary>
    public const string AlertingManage = "alerting.manage";

    /// <summary>Change the AI models, their keys, prompts and limits, and read what users said about the answers.</summary>
    public const string AiManage = "ai.manage";

    /// <summary>Change licenses.</summary>
    public const string LicensesManage = "licenses.manage";

    /// <summary>Read who did what, and check the agents' logs.</summary>
    public const string AuditRead = "audit.read";

    /// <summary>Read how much the portal and the assistant are used.</summary>
    public const string UsageRead = "usage.read";

    /// <summary>Read and change the roles of users.</summary>
    public const string UsersManage = "users.manage";

    /// <summary>Read fields marked as personal without the mask.</summary>
    public const string PersonalRead = "personal.read";

    /// <summary>All that someone has who was only invited to help others. At which records, their owner decides.</summary>
    private static readonly string[] Invited = [RecordsUse, AccountManage];

    private static readonly string[] Everyone = [DataRead, OwnManage, RecordsUse, RecordsShare, AccountManage, AssistantUse];

    /// <summary>What a viewer has too when the users of an installation work together, and is staff's alone when they do not.</summary>
    private static readonly string[] Colleagues = [OperationsRead, UsersSearch];

    private static readonly string[] Work = [OperationsManage, SupportUse];

    private static readonly string[] Administration =
    [
        AdministrationUse, WorkflowsManage, AgentsManage, DetectionManage, HygieneManage, ReportsSchedule, AlertingManage,
        AiManage, LicensesManage, AuditRead, UsageRead, UsersManage, PersonalRead,
    ];

    /// <summary>With these an admin only reads, or opens the pages where the others are used.</summary>
    private static readonly string[] AdministrationReads = [AdministrationUse, AuditRead, UsageRead, PersonalRead];

    /// <summary>Every permission.</summary>
    public static readonly IReadOnlyList<string> All = [.. Everyone, .. Colleagues, .. Work, .. Administration];

    private static readonly FrozenSet<string> Member = Invited.ToFrozenSet(StringComparer.Ordinal);
    private static readonly FrozenSet<string> Customer = Everyone.ToFrozenSet(StringComparer.Ordinal);
    private static readonly FrozenSet<string> Viewer = Everyone.Concat(Colleagues).ToFrozenSet(StringComparer.Ordinal);
    private static readonly FrozenSet<string> Operator = Viewer.Concat(Work).ToFrozenSet(StringComparer.Ordinal);
    private static readonly FrozenSet<string> Admin = All.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Whether a change with <paramref name="permission"/> needs a sign-in that is not long ago: it changes the installation,
    /// gives somebody a way to the user's records, or takes them all out or away.
    /// </summary>
    public static bool NeedsRecentSignIn(string permission) => permission is RecordsShare or AccountManage or SupportUse || Administration.Except(AdministrationReads, StringComparer.Ordinal).Contains(permission, StringComparer.Ordinal);

    /// <summary>
    /// The permissions of someone with these roles; none without a known role. <paramref name="separateUsers"/>: the
    /// users of the installation are strangers to each other (<c>Access:SeparateUsers</c>).
    /// </summary>
    public static IReadOnlySet<string> Of(IEnumerable<string> roles, bool separateUsers) => AuthRoles.Strongest(roles) switch
    {
        AuthRoles.Admin => Admin,
        AuthRoles.Operator => Operator,
        AuthRoles.Member => Member,
        AuthRoles.Viewer => separateUsers ? Customer : Viewer,
        _ => FrozenSet<string>.Empty,
    };
}
