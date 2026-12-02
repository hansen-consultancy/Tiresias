using Tiresias.Client;

namespace Tiresias.App.Logic;

/// <summary>What the Installed list says of a row's publisher: one the user trusts, one checked but not trusted, or none checked.</summary>
public enum PublisherTrust
{
    /// <summary>No checked publisher: no valid signature or marketplace id, so any name shown is only a claim.</summary>
    Unverified,

    /// <summary>A valid signature's or the marketplace's publisher the user hasn't trusted.</summary>
    Verified,

    /// <summary>A checked publisher the user trusts (Home hides its findings).</summary>
    Trusted,
}

/// <summary>The Installed page's Publisher picker.</summary>
public enum PublisherFilter { All, Trusted, Verified, Unverified }

/// <summary>Publisher trust for the Installed list's column and its Publisher picker.</summary>
public static class InstalledTrust
{
    /// <param name="verified">The checked publisher: a valid signature's, or an extension's marketplace publisher; <c>null</c> for none.</param>
    public static PublisherTrust Of(Publisher? verified, Dismissals dismissals) =>
        verified is null ? PublisherTrust.Unverified : dismissals.Trusts(verified) ? PublisherTrust.Trusted : PublisherTrust.Verified;

    public static bool Keeps(PublisherFilter filter, PublisherTrust trust) => filter switch
    {
        PublisherFilter.Trusted => trust == PublisherTrust.Trusted,
        PublisherFilter.Verified => trust == PublisherTrust.Verified,
        PublisherFilter.Unverified => trust == PublisherTrust.Unverified,
        _ => true,
    };

    /// <summary>The string key of the column's tooltip and the details' spoken trust.</summary>
    public static string Tip(PublisherTrust trust) => trust switch
    {
        PublisherTrust.Trusted => "Installed_TrustTrustedTip",
        PublisherTrust.Verified => "Installed_TrustVerifiedTip",
        _ => "Installed_TrustUnverifiedTip",
    };
}
