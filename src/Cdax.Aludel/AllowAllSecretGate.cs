using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>The default gate: every scope is open. A host with scope lifecycle rules supplies its own gate.</summary>
public sealed class AllowAllSecretGate : ISecretGate
{
    public static AllowAllSecretGate Instance { get; } = new();

    public Task<string?> DenialAsync(Scope scope, SecretAuditAction action, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ct.ThrowIfCancellationRequested();
        return Task.FromResult<string?>(null);
    }
}
