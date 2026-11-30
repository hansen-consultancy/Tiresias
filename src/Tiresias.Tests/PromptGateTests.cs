using Tiresias.App.Logic;

namespace Tiresias.Tests;

public class PromptGateTests
{
    [Test]
    public void A_hello_prompt_asked_from_the_background_takes_the_front_first() =>
        Assert.That(PromptGate.TakesFront(PromptKind.Hello, onUiThread: false, ownsForeground: false), Is.True);

    [TestCase(PromptKind.Hello, true, false)]
    [TestCase(PromptKind.Hello, false, true)]
    [TestCase(PromptKind.Hello, true, true)]
    [TestCase(PromptKind.Uac, false, false)]
    [TestCase(PromptKind.Uac, true, false)]
    public void Prompts_the_app_can_bring_forward_stay_passive(PromptKind kind, bool onUiThread, bool ownsForeground) =>
        Assert.That(PromptGate.TakesFront(kind, onUiThread, ownsForeground), Is.False);
}
