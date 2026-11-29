namespace Cdax.Aludel;

/// <summary>Store settings. The domain string names the sealing context, so a second deployment cannot open the first's records.</summary>
public sealed record SecretStoreOptions
{
    /// <summary>Default sealing domain. A host that already holds sealed data passes its existing domain string.</summary>
    public const string DefaultDomain = "cdax.aludel";

    public string Domain { get; init; } = DefaultDomain;

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Domain) || Domain.Contains('|', StringComparison.Ordinal))
        {
            throw new ArgumentException("The sealing domain must be non-empty and must not contain '|'.", nameof(Domain));
        }
    }
}
