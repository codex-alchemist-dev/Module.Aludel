using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>Storage and audit key for a scope: its canonical text form from <c>Cdax.Core</c>. Never a secret.</summary>
public static class ScopeKeys
{
    public static string Of(Scope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return scope.ToString();
    }
}
