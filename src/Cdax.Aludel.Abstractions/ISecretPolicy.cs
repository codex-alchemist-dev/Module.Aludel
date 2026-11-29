using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>
/// One caller's permission to use one purpose on one secret, in one scope. A null <see cref="Name"/>
/// covers every secret in the scope; use it only for callers the operator trusts with the whole scope.
/// <see cref="Principal"/> is the caller in its canonical text form (<c>service:&lt;id&gt;</c>).
/// </summary>
public sealed record SecretGrant(string Principal, string ScopeKey, SecretName? Name, SecretPurpose Purpose);

/// <summary>
/// Decides whether a caller may use a secret for a purpose. Deny by default: without a matching grant the
/// answer is no. The store checks this before any value moves, and records the decision in the audit log.
/// </summary>
public interface ISecretPolicy
{
    Task<bool> AllowsAsync(Principal caller, Scope scope, SecretName? name, SecretPurpose purpose, CancellationToken ct);
}

public static class SecretPurposes
{
    /// <summary>Required for writes, deletes and crypto-erase when the caller names no purpose. Grant it only to managers.</summary>
    public static SecretPurpose Manage { get; } = new("secrets.manage");
}
