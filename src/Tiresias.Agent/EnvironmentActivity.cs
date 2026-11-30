using System.Text.Json;
using Tiresias.Audit;

namespace Tiresias.Agent;

/// <summary>The activity record for an environment hand-over: the names and who asked, never a value.</summary>
public static class EnvironmentActivity
{
    /// <summary>
    /// With a <paramref name="commandLine"/> (<c>tir run</c>) the record names the whole command, since its
    /// program alone (cmd, pwsh) says nothing about what ran.
    /// </summary>
    public static AuditRecord Record(bool allowed, string program, IEnumerable<string> names, string? process, IReadOnlyList<string>? commandLine = null) =>
        new(allowed ? AuditKind.Allow : AuditKind.Deny, Consumer: "environment",
            Service: commandLine is { Count: > 0 } ? Readable(commandLine) : program, Reason: string.Join(", ", names), Process: process);

    /// <summary>Arguments quoted only where needed, as JSON strings so spaces and control characters stay visible.</summary>
    static string Readable(IReadOnlyList<string> commandLine) =>
        string.Join(' ', commandLine.Select(arg => arg.Length > 0 && !arg.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c == '"')
            ? arg : JsonSerializer.Serialize(arg)));
}
