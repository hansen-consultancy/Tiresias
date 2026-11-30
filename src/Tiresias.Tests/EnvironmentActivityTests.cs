using Tiresias.Agent;
using Tiresias.Audit;

namespace Tiresias.Tests;

public class EnvironmentActivityTests
{
    [Test]
    public void Tir_run_names_the_whole_command_not_just_its_shell()
    {
        var record = EnvironmentActivity.Record(true, "cmd", ["TOKEN (global, raw value)"], @"C:\tools\build.exe",
            ["cmd", "/c", "dotnet", "nuget", "push", @"C:\out\My Package.nupkg", "--api-key", "%TOKEN%"]);

        Assert.That(record.Kind, Is.EqualTo(AuditKind.Allow));
        Assert.That(record.Service, Is.EqualTo(@"cmd /c dotnet nuget push ""C:\\out\\My Package.nupkg"" --api-key %TOKEN%"));
        Assert.That(record.Process, Is.EqualTo(@"C:\tools\build.exe"));
        Assert.That(record.Reason, Is.EqualTo("TOKEN (global, raw value)"));
    }

    [Test]
    public void Control_characters_and_empty_arguments_stay_visible()
    {
        var record = EnvironmentActivity.Record(false, "tool", [], null, ["tool", "a\nb", ""]);

        Assert.That(record.Service, Is.EqualTo(@"tool ""a\nb"" """""));
    }

    [Test]
    public void Without_a_command_line_the_program_is_named()
    {
        var record = EnvironmentActivity.Record(false, "terminal", ["A", "B"], "pwsh.exe");

        Assert.That((record.Kind, record.Service, record.Reason), Is.EqualTo((AuditKind.Deny, "terminal", "A, B")));
    }
}
