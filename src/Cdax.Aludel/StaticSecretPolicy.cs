using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>
/// A fixed grant list loaded at bootstrap from host configuration. It is deny by default: anything not listed is refused.
/// Changes take effect on restart, so a change never widens access mid-run.
/// </summary>
public sealed class StaticSecretPolicy : ISecretPolicy
{
    private readonly HashSet<SecretGrant> _grants;

    public StaticSecretPolicy(IEnumerable<SecretGrant> grants)
    {
        ArgumentNullException.ThrowIfNull(grants);
        _grants = new HashSet<SecretGrant>(grants);
    }

    public static StaticSecretPolicy DenyAll { get; } = new(Array.Empty<SecretGrant>());

    public Task<bool> AllowsAsync(Principal caller, Scope scope, SecretName? name, SecretPurpose purpose, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(scope);
        ct.ThrowIfCancellationRequested();

        var principal = caller.ToString();
        var scopeKey = ScopeKeys.Of(scope);
        var allowed = _grants.Any(grant =>
            grant.Principal == principal
            && grant.ScopeKey == scopeKey
            && grant.Purpose == purpose
            && (grant.Name is null || grant.Name == name));
        return Task.FromResult(allowed);
    }
}
