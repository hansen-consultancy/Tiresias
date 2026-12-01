using System.IO;
using System.Reflection.PortableExecutable;
using NUnit.Framework;
using Tiresias.Agent;
using ReleaseImage = Tiresias.Agent.RecoveryHelperImage.ReleaseImage;

namespace Tiresias.App.Tests;

public class RecoveryHelperImageTests
{
    static readonly ReleaseImage Client = new("tir.dll", "tir", "1.2.3.0", "1.2.3+build", Machine.Amd64, "publisher-leaf", false);
    static readonly ReleaseImage Helper = Client with { OriginalName = "tiresias-recovery.dll", Product = "Tiresias recovery enrollment", NativeHelper = true };
    static readonly ReleaseImage AdminHelper = Client with { OriginalName = "tiresias-admin-helper.dll", Product = "Tiresias admin tier", NativeHelper = true };

    [Test]
    public void The_host_accepts_only_its_native_helper_from_the_same_signed_build()
    {
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper), Is.True);
        Assert.That(RecoveryHelperImage.Matches("TIR.EXE", Client, Helper), Is.True);
        Assert.That(RecoveryHelperImage.Matches("TIR.EXE", Client with { OriginalName = "TIR.DLL" }, Helper), Is.False);
        Assert.That(RecoveryHelperImage.Matches("Tiresias.exe", Client with { OriginalName = "Tiresias.dll", Product = "Tiresias" }, Helper), Is.True);
        Assert.That(RecoveryHelperImage.Matches("Tiresias.exe", Client, Helper), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { OriginalName = Client.OriginalName }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { Product = "Another tool" }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { NativeHelper = false }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { Machine = Machine.Arm64 }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { Signer = "another-leaf" }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { ProductVersion = "1.2.3+earlier-build" }), Is.False);
        Assert.That(RecoveryHelperImage.Matches("tir.exe", Client, Helper with { FileVersion = "1.1.1.0" }), Is.False);

        Assert.That(RecoveryHelperImage.MatchesAdminHelper("tir.exe", Client, AdminHelper), Is.True);
        Assert.That(RecoveryHelperImage.MatchesAdminHelper("Tiresias.exe", Client with { OriginalName = "Tiresias.dll", Product = "Tiresias" }, AdminHelper), Is.True);
        Assert.That(RecoveryHelperImage.MatchesAdminHelper("tir.exe", Client, Helper), Is.False, "recovery helper must not pass as admin helper");
        Assert.That(RecoveryHelperImage.MatchesAdminHelper("tir.exe", Client, AdminHelper with { NativeHelper = false }), Is.False);
        Assert.That(RecoveryHelperImage.MatchesAdminHelper("tir.exe", Client, AdminHelper with { Signer = "another-leaf" }), Is.False);
    }

    [Test]
    public void Missing_and_unsigned_files_are_refused_and_their_handles_are_released()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var client = Path.Combine(directory.FullName, "tir.exe");
            Assert.Throws<InvalidOperationException>(() => RecoveryHelperImage.OpenForClient(client));
            Assert.Throws<InvalidOperationException>(() => RecoveryHelperImage.OpenAdminHelperForClient(client));
            File.Copy(typeof(RecoveryHelperImage).Assembly.Location, client);
            File.Copy(client, Path.Combine(directory.FullName, RecoveryHelperImage.HelperName));
            File.Copy(client, Path.Combine(directory.FullName, RecoveryHelperImage.AdminHelperName));
            Assert.Throws<InvalidOperationException>(() => RecoveryHelperImage.OpenForClient(client));
            Assert.Throws<InvalidOperationException>(() => RecoveryHelperImage.OpenAdminHelperForClient(client));
            using var reopened = File.Open(client, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Test]
    public void Managed_image_metadata_is_read_from_its_embedded_version_resource()
    {
        var image = RecoveryHelperImage.ReadMetadata(typeof(RecoveryHelperImage).Assembly.Location, "test");
        Assert.That(image.OriginalName, Is.EqualTo("Tiresias.Agent.dll"));
        Assert.That(image.FileVersion, Is.Not.Empty);
        Assert.That(image.ProductVersion, Is.Not.Empty);
        Assert.That(image.NativeHelper, Is.False);
    }

    [Test, Explicit("Requires a published native image.")]
    public void Published_native_helper_carries_the_required_identity_and_loader_flags()
    {
        var path = Environment.GetEnvironmentVariable("TIRESIAS_NATIVE_RECOVERY_IMAGE");
        Assert.That(path, Is.Not.Null.And.Not.Empty);
        var helper = RecoveryHelperImage.ReadMetadata(path!, "test");
        Assert.That(helper.OriginalName, Is.EqualTo(Helper.OriginalName));
        Assert.That(helper.Product, Is.EqualTo(Helper.Product));
        Assert.That(helper.NativeHelper, Is.True);
        if (Environment.GetEnvironmentVariable("TIRESIAS_RECOVERY_CLIENTS") is { Length: > 0 } clients)
            foreach (var name in new[] { "tir.exe", "Tiresias.exe" })
            {
                var client = RecoveryHelperImage.ReadMetadata(Path.Combine(clients, name), "test");
                Assert.That(RecoveryHelperImage.Matches(name, client, helper), Is.True, name);
            }
    }

    [Test, Explicit("Requires an independently verified embedded signature.")]
    public void Embedded_signature_returns_the_verified_leaf()
    {
        var path = Environment.GetEnvironmentVariable("TIRESIAS_SIGNED_TEST_IMAGE")!;
        using var held = SourceHandle.Open(path, directory: false);
        var leaf = RecoveryHelperImage.VerifiedSigner(path, held);
        Assert.That(leaf, Is.EqualTo(Environment.GetEnvironmentVariable("TIRESIAS_SIGNED_TEST_LEAF")));
    }

    [Test, Explicit("Requires an extracted, signed release.")]
    public void Signed_release_clients_verify_the_packaged_helper()
    {
        var directory = Environment.GetEnvironmentVariable("TIRESIAS_SIGNED_RECOVERY_CLIENT");
        Assert.That(directory, Is.Not.Null.And.Not.Empty);
        foreach (var name in new[] { "tir.exe", "Tiresias.exe" })
        {
            using var helper = RecoveryHelperImage.OpenForClient(Path.Combine(directory!, name));
            Assert.That(helper.Path, Is.EqualTo(Path.Combine(directory!, RecoveryHelperImage.HelperName)));
        }
    }

    [Test, Explicit("Requires a published native admin helper image.")]
    public void Published_native_admin_helper_carries_the_required_identity_and_loader_flags()
    {
        var path = Environment.GetEnvironmentVariable("TIRESIAS_NATIVE_ADMIN_IMAGE");
        Assert.That(path, Is.Not.Null.And.Not.Empty);
        var helper = RecoveryHelperImage.ReadMetadata(path!, "test");
        Assert.That(helper.OriginalName, Is.EqualTo(AdminHelper.OriginalName));
        Assert.That(helper.Product, Is.EqualTo(AdminHelper.Product));
        Assert.That(helper.NativeHelper, Is.True);
        if (Environment.GetEnvironmentVariable("TIRESIAS_RECOVERY_CLIENTS") is { Length: > 0 } clients)
            foreach (var name in new[] { "tir.exe", "Tiresias.exe" })
            {
                var client = RecoveryHelperImage.ReadMetadata(Path.Combine(clients, name), "test");
                Assert.That(RecoveryHelperImage.MatchesAdminHelper(name, client, helper), Is.True, name);
            }
    }

    [Test, Explicit("Requires an extracted, signed release.")]
    public void Signed_release_clients_verify_the_packaged_admin_helper()
    {
        var directory = Environment.GetEnvironmentVariable("TIRESIAS_SIGNED_RECOVERY_CLIENT");
        Assert.That(directory, Is.Not.Null.And.Not.Empty);
        foreach (var name in new[] { "tir.exe", "Tiresias.exe" })
        {
            using var helper = RecoveryHelperImage.OpenAdminHelperForClient(Path.Combine(directory!, name));
            Assert.That(helper.Path, Is.EqualTo(Path.Combine(directory!, RecoveryHelperImage.AdminHelperName)));
        }

        // The helper verifies itself too before an install copies anything; a build that can't run here
        // (Arm64 on an x64 runner) is left to the x64 one, which runs the same code.
        var path = Path.Combine(directory!, RecoveryHelperImage.AdminHelperName);
        if (RecoveryHelperImage.ReadMetadata(path, "").Machine != (System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? Machine.Arm64 : Machine.Amd64))
            return;
        using var self = System.Diagnostics.Process.Start(path, "--admin-tier verify-self")!;
        Assert.That(self.WaitForExit(30_000), Is.True);
        Assert.That(self.ExitCode, Is.Zero, "the signed admin helper refuses its own signature");
    }
}
