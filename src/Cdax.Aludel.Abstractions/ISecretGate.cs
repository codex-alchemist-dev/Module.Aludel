using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>
/// A host-supplied check on the scope itself, for example "this owner is active". It runs before the policy.
/// Return a reason to deny, or null to let the operation continue. The store records the decision either way.
/// </summary>
public interface ISecretGate
{
    Task<string?> DenialAsync(Scope scope, SecretAuditAction action, CancellationToken ct);
}
