using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>
/// The one store for secrets that are not bootstrap values. Implementations check the caller, the scope gate,
/// the policy and the audit write before any value moves. Only host (service or system) principals may call it.
/// </summary>
public interface ISecretStore
{
    /// <summary>Stores or replaces a secret.</summary>
    Task PutAsync(Principal caller, Scope scope, SecretName name, SecretValue value, CancellationToken ct);

    /// <summary>Reads the latest version of a secret for a stated purpose.</summary>
    Task<SecretValue> GetAsync(Principal caller, Scope scope, SecretName name, SecretPurpose purpose, CancellationToken ct);

    /// <summary>Deletes one secret.</summary>
    Task DeleteAsync(Principal caller, Scope scope, SecretName name, CancellationToken ct);

    /// <summary>
    /// Destroys a scope's data key and every secret in it. The ciphertext stays on disk but cannot be opened.
    /// The scope gate decides whether this is allowed in a given state; the store does not assume one.
    /// </summary>
    Task CryptoEraseAsync(Principal caller, Scope scope, CancellationToken ct);
}
