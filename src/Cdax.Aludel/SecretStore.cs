using System.Security.Cryptography;
using Cdax.Core;

namespace Cdax.Aludel;

/// <summary>
/// Secret store with one data key per scope, wrapped by the KEK. Each secret version is sealed under that data key
/// with its scope, name and version bound as associated data, so a record copied to another scope fails to open.
/// Only host (service or system) principals pass. Every operation writes its audit event first, and a failed
/// audit write stops the operation.
/// </summary>
public sealed class SecretStore(
    IKekProvider kek,
    ISecretRecordRepository records,
    ISecretPolicy policy,
    ISecretAuditSink audit,
    ISecretGate gate,
    TimeProvider time,
    SecretStoreOptions? options = null) : ISecretStore
{
    private const int _dataKeyBytes = 32;

    private readonly SecretStoreOptions _options = Validated(options);

    public async Task PutAsync(Principal caller, Scope scope, SecretName name, SecretValue value, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(value);
        await AuthorizeAsync(caller, scope, SecretAuditAction.Put, name, null, ct);

        var scopeKey = ScopeKeys.Of(scope);
        var dataKey = await DataKeyAsync(scopeKey, create: true, ct);
        try
        {
            var current = await records.GetSecretAsync(scopeKey, name.Value, ct);
            var version = (current?.Version ?? 0) + 1;
            var sealedValue = SecretCrypto.Seal(dataKey, value.Bytes, SecretCrypto.SecretAad(_options.Domain, scopeKey, name.Value, version));
            await records.PutSecretAsync(
                new SecretRecord(scopeKey, name.Value, version, sealedValue.Nonce, sealedValue.Ciphertext, sealedValue.Tag, time.GetUtcNow()),
                ct);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    public async Task<SecretValue> GetAsync(Principal caller, Scope scope, SecretName name, SecretPurpose purpose, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(purpose);
        await AuthorizeAsync(caller, scope, SecretAuditAction.Get, name, purpose, ct);

        var scopeKey = ScopeKeys.Of(scope);
        var stored = await records.GetSecretAsync(scopeKey, name.Value, ct)
            ?? throw new SecretNotFoundException($"No secret '{name.Value}' in scope '{scopeKey}'.");
        var dataKey = await DataKeyAsync(scopeKey, create: false, ct);
        try
        {
            var aad = SecretCrypto.SecretAad(_options.Domain, scopeKey, name.Value, stored.Version);
            var plaintext = SecretCrypto.Open(dataKey, stored.Nonce.Span, stored.Ciphertext.Span, stored.Tag.Span, aad);
            try
            {
                return new SecretValue(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    public async Task DeleteAsync(Principal caller, Scope scope, SecretName name, CancellationToken ct)
    {
        await AuthorizeAsync(caller, scope, SecretAuditAction.Delete, name, null, ct);
        var scopeKey = ScopeKeys.Of(scope);
        if (!await records.DeleteSecretAsync(scopeKey, name.Value, ct))
        {
            throw new SecretNotFoundException($"No secret '{name.Value}' in scope '{scopeKey}'.");
        }
    }

    public async Task CryptoEraseAsync(Principal caller, Scope scope, CancellationToken ct)
    {
        await AuthorizeAsync(caller, scope, SecretAuditAction.CryptoErase, null, null, ct);

        // Destroy the data key first, so the ciphertext is unreadable even if the row delete is interrupted.
        var scopeKey = ScopeKeys.Of(scope);
        await records.EraseScopeKeyAsync(scopeKey, time.GetUtcNow(), ct);
        await records.DeleteScopeSecretsAsync(scopeKey, ct);
    }

    /// <summary>
    /// Gate for every operation. Writes one audit event (allowed or denied) before returning or throwing.
    /// Non-host callers are denied outright. Then the scope gate runs, then the policy for the stated purpose.
    /// </summary>
    private async Task AuthorizeAsync(
        Principal caller,
        Scope scope,
        SecretAuditAction action,
        SecretName? name,
        SecretPurpose? purpose,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(scope);

        string? denial = caller.Kind is PrincipalKind.Service or PrincipalKind.System
            ? null
            : "only host (service or system) principals may reach the secret store";

        denial ??= await gate.DenialAsync(scope, action, ct);

        if (denial is null)
        {
            var effective = purpose ?? SecretPurposes.Manage;
            if (!await policy.AllowsAsync(caller, scope, name, effective, ct))
            {
                denial = $"purpose '{effective.Value}' is not granted to '{caller}' in this scope";
            }
        }

        var outcome = denial is null ? SecretAuditOutcome.Allowed : SecretAuditOutcome.Denied;
        await audit.RecordAsync(
            new SecretAuditEvent(time.GetUtcNow(), action, outcome, caller.ToString(), ScopeKeys.Of(scope), name?.Value, purpose?.Value, denial),
            ct);

        if (denial is not null)
        {
            throw new SecretAccessDeniedException(denial);
        }
    }

    /// <summary>Returns the plaintext data key for a scope. Creates it when <paramref name="create"/> is true. Caller zeroes it.</summary>
    private async Task<byte[]> DataKeyAsync(string scopeKey, bool create, CancellationToken ct)
    {
        var existing = await records.GetScopeKeyAsync(scopeKey, ct);
        if (existing is null)
        {
            if (!create)
            {
                throw new SecretNotFoundException($"Scope '{scopeKey}' has no data key.");
            }

            var fresh = RandomNumberGenerator.GetBytes(_dataKeyBytes);
            var wrapped = await kek.WrapAsync(fresh, SecretCrypto.DataKeyAad(_options.Domain, scopeKey, kek.CurrentKeyId), ct);
            var record = new ScopeKeyRecord(scopeKey, kek.CurrentKeyId, wrapped, time.GetUtcNow(), null);
            if (await records.TryInsertScopeKeyAsync(record, ct))
            {
                return fresh;
            }

            // Another writer created the key first. Discard ours and use theirs.
            CryptographicOperations.ZeroMemory(fresh);
            existing = await records.GetScopeKeyAsync(scopeKey, ct)
                ?? throw new InvalidOperationException("The scope's data key disappeared after a lost insert race.");
        }

        if (existing.DestroyedAt is not null)
        {
            throw new SecretAccessDeniedException("this scope's data key was crypto-erased");
        }

        var key = await kek.UnwrapAsync(existing.KeyId, existing.WrappedKey, SecretCrypto.DataKeyAad(_options.Domain, scopeKey, existing.KeyId), ct);
        return key.ToArray();
    }

    private static SecretStoreOptions Validated(SecretStoreOptions? options)
    {
        var value = options ?? new SecretStoreOptions();
        value.Validate();
        return value;
    }
}
