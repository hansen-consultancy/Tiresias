namespace Tiresias.App.Logic;

/// <summary>
/// Whether the card before a prompt must be clicked first (docs/app-design.md, rule 13). Windows
/// accepts a Windows Hello answer only while its prompt is the foreground window: a prompt left
/// behind another app shows the face as recognised, then fails. The app can bring the prompt forward
/// only while it owns the foreground, and a request from <c>tir</c> or the NuGet plugin under a
/// background process (an AI agent, a build) hands it no right to take it. A click on the card does.
/// </summary>
public static class PromptGate
{
    /// <summary>
    /// Whether the card should try to take the foreground before the prompt. Only a Hello prompt
    /// needs it (UAC brings its own prompt forward), and only for a request the user didn't start in
    /// the app: on the app's UI thread the user just clicked something, and an app already in front
    /// can bring the prompt itself. When the card can't take the foreground either, it shows
    /// Continue and the prompt waits for that click.
    /// </summary>
    public static bool TakesFront(PromptKind kind, bool onUiThread, bool ownsForeground) =>
        kind == PromptKind.Hello && !onUiThread && !ownsForeground;
}
