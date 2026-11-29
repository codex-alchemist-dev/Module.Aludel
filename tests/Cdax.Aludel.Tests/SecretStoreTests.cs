using System.Security.Cryptography;
using Cdax.Aludel.Fakes;
using Cdax.Core;
using Microsoft.Extensions.Time.Testing;

namespace Cdax.Aludel.Tests;

public sealed class SecretStoreTests : IDisposable
{
    private static readonly Principal _host = Principal.Service("gateway");
    private static readonly Scope _installation = Scope.Install("main");
    private static readonly Scope _tenant = Scope.Tenant("acme");
    private static readonly SecretName _name = new("provider.key");
    private static readonly SecretPurpose _purpose = new("gateway.call");

    private readonly InMemorySecretRecordRepository _records = new();
    private readonly InMemorySecretAuditSink _audit = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.Parse("2026-11-29T00:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
    private readonly SoftwareKekProvider _kek = new("kek-1", RandomNumberGenerator.GetBytes(32));

    public void Dispose() => _kek.Dispose();

    private SecretStore Build(ISecretPolicy? policy = null, ISecretGate? gate = null, SecretStoreOptions? options = null) =>
        new(_kek, _records, policy ?? AllowAll(), _audit, gate ?? AllowAllSecretGate.Instance, _time, options);

    private static StaticSecretPolicy AllowAll() =>
        new StaticSecretPolicy([
            new SecretGrant(_host.ToString(), ScopeKeys.Of(_installation), null, _purpose),
            new SecretGrant(_host.ToString(), ScopeKeys.Of(_installation), null, SecretPurposes.Manage),
            new SecretGrant(_host.ToString(), ScopeKeys.Of(_tenant), null, _purpose),
            new SecretGrant(_host.ToString(), ScopeKeys.Of(_tenant), null, SecretPurposes.Manage),
        ]);

    [Fact]
    public async Task PutThenGet_returns_the_stored_value()
    {
        var store = Build();
        await store.PutAsync(_host, _installation, _name, SecretValue.FromText("sk-test-123"), TestContext.Current.CancellationToken);

        using var value = await store.GetAsync(_host, _installation, _name, _purpose, TestContext.Current.CancellationToken);

        Assert.Equal("sk-test-123", System.Text.Encoding.UTF8.GetString(value.Bytes));
    }

    [Fact]
    public async Task Second_put_replaces_the_value_and_bumps_the_version()
    {
        var store = Build();
        await store.PutAsync(_host, _installation, _name, SecretValue.FromText("first"), TestContext.Current.CancellationToken);
        await store.PutAsync(_host, _installation, _name, SecretValue.FromText("second"), TestContext.Current.CancellationToken);

        using var value = await store.GetAsync(_host, _installation, _name, _purpose, TestContext.Current.CancellationToken);

        Assert.Equal("second", System.Text.Encoding.UTF8.GetString(value.Bytes));
        Assert.Equal(2, (await _records.GetSecretAsync(ScopeKeys.Of(_installation), _name.Value, TestContext.Current.CancellationToken))!.Version);
    }

    [Fact]
    public async Task Get_of_a_missing_secret_throws_not_found()
    {
        var store = Build();
        await store.PutAsync(_host, _installation, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<SecretNotFoundException>(() =>
            store.GetAsync(_host, _installation, new SecretName("other.key"), _purpose, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Non_host_principal_is_denied_and_the_denial_is_audited()
    {
        var store = Build();
        var agent = Principal.Agent("charles");

        await Assert.ThrowsAsync<SecretAccessDeniedException>(() =>
            store.PutAsync(agent, _installation, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken));

        var denied = Assert.Single(_audit.Events);
        Assert.Equal(SecretAuditOutcome.Denied, denied.Outcome);
        Assert.Equal("agent:charles", denied.Caller);
        Assert.Null(await _records.GetSecretAsync(ScopeKeys.Of(_installation), _name.Value, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Scope_gate_denial_stops_the_operation_before_any_value_moves()
    {
        var gate = new DenyingGate("scope is suspended");
        var store = Build(gate: gate);

        var error = await Assert.ThrowsAsync<SecretAccessDeniedException>(() =>
            store.PutAsync(_host, _tenant, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken));

        Assert.Equal("scope is suspended", error.Reason);
        Assert.Equal(SecretAuditAction.Put, Assert.Single(_audit.Events).Action);
        Assert.Null(await _records.GetSecretAsync(ScopeKeys.Of(_tenant), _name.Value, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Missing_grant_denies_the_purpose_and_names_it_in_the_audit()
    {
        var store = Build(policy: StaticSecretPolicy.DenyAll);
        await Assert.ThrowsAsync<SecretAccessDeniedException>(() => store.GetAsync(_host, _installation, _name, _purpose, TestContext.Current.CancellationToken));

        var entry = Assert.Single(_audit.Events);
        Assert.Equal(SecretAuditOutcome.Denied, entry.Outcome);
        Assert.Equal("gateway.call", entry.Purpose);
        Assert.Equal("service:gateway", entry.Caller);
    }

    [Fact]
    public async Task Failed_audit_write_stops_the_put()
    {
        var store = Build();
        _audit.FailWrites = true;

        await Assert.ThrowsAsync<IOException>(() => store.PutAsync(_host, _installation, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken));

        Assert.Null(await _records.GetSecretAsync(ScopeKeys.Of(_installation), _name.Value, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Crypto_erase_makes_the_scope_unreadable_and_refuses_new_writes()
    {
        var store = Build();
        await store.PutAsync(_host, _tenant, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken);

        await store.CryptoEraseAsync(_host, _tenant, TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<SecretNotFoundException>(() => store.GetAsync(_host, _tenant, _name, _purpose, TestContext.Current.CancellationToken));
        var error = await Assert.ThrowsAsync<SecretAccessDeniedException>(() =>
            store.PutAsync(_host, _tenant, _name, SecretValue.FromText("y"), TestContext.Current.CancellationToken));
        Assert.Contains("crypto-erased", error.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_record_copied_to_another_scope_does_not_open()
    {
        var store = Build();
        await store.PutAsync(_host, _installation, _name, SecretValue.FromText("secret"), TestContext.Current.CancellationToken);
        var original = (await _records.GetSecretAsync(ScopeKeys.Of(_installation), _name.Value, TestContext.Current.CancellationToken))!;
        await _records.PutSecretAsync(original with { ScopeKey = ScopeKeys.Of(_tenant) }, TestContext.Current.CancellationToken);
        await store.PutAsync(_host, _tenant, new SecretName("filler"), SecretValue.FromText("f"), TestContext.Current.CancellationToken);

        await Assert.ThrowsAnyAsync<CryptographicException>(() => store.GetAsync(_host, _tenant, _name, _purpose, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_store_with_another_domain_cannot_open_records_from_the_first()
    {
        var first = Build(options: new SecretStoreOptions { Domain = "host.one" });
        await first.PutAsync(_host, _installation, _name, SecretValue.FromText("x"), TestContext.Current.CancellationToken);

        var second = Build(options: new SecretStoreOptions { Domain = "host.two" });

        await Assert.ThrowsAnyAsync<CryptographicException>(() => second.GetAsync(_host, _installation, _name, _purpose, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("")]
    [InlineData("has|pipe")]
    [InlineData("   ")]
    public void Options_reject_an_empty_or_unsafe_domain(string domain)
    {
        Assert.Throws<ArgumentException>(() => Build(options: new SecretStoreOptions { Domain = domain }));
    }

    private sealed class DenyingGate(string reason) : ISecretGate
    {
        public Task<string?> DenialAsync(Scope scope, SecretAuditAction action, CancellationToken ct) => Task.FromResult<string?>(reason);
    }
}
