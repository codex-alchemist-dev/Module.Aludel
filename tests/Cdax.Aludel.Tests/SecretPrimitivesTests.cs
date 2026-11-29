using System.Security.Cryptography;
using Cdax.Core;

namespace Cdax.Aludel.Tests;

public sealed class SecretPrimitivesTests
{
    [Theory]
    [InlineData("Upper")]
    [InlineData("has space")]
    [InlineData("")]
    public void Secret_names_must_be_lowercase_and_safe(string name)
    {
        Assert.ThrowsAny<ArgumentException>(() => new SecretName(name));
    }

    [Theory]
    [InlineData("1starts-with-digit")]
    [InlineData("name")]
    [InlineData("a.b_c-d")]
    public void Valid_secret_names_are_accepted(string name)
    {
        Assert.Equal(name, new SecretName(name).Value);
    }

    [Fact]
    public void Purpose_must_start_with_a_letter()
    {
        Assert.Throws<ArgumentException>(() => new SecretPurpose("9lives"));
    }

    [Fact]
    public void Secret_value_redacts_itself_and_zeroes_on_dispose()
    {
        var value = SecretValue.FromText("hunter2");

        Assert.Equal("[redacted]", value.ToString());
        value.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = value.Bytes.Length);
    }

    [Fact]
    public void Empty_secret_value_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new SecretValue(ReadOnlySpan<byte>.Empty));
    }

    [Fact]
    public void Kek_provider_refuses_a_wrong_key_length()
    {
        Assert.Throws<ArgumentException>(() => new SoftwareKekProvider("kek-1", new byte[16]));
    }

    [Fact]
    public async Task Kek_round_trips_a_data_key_and_rejects_an_unknown_key_id()
    {
        using var kek = new SoftwareKekProvider("kek-1", RandomNumberGenerator.GetBytes(32));
        var dataKey = RandomNumberGenerator.GetBytes(32);
        var aad = "aad"u8.ToArray();

        var wrapped = await kek.WrapAsync(dataKey, aad, TestContext.Current.CancellationToken);
        var unwrapped = await kek.UnwrapAsync("kek-1", wrapped, aad, TestContext.Current.CancellationToken);

        Assert.Equal(dataKey, unwrapped.ToArray());
        await Assert.ThrowsAsync<CryptographicException>(() => kek.UnwrapAsync("kek-0", wrapped, aad, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Kek_rejects_associated_data_that_does_not_match()
    {
        using var kek = new SoftwareKekProvider("kek-1", RandomNumberGenerator.GetBytes(32));
        var wrapped = await kek.WrapAsync(RandomNumberGenerator.GetBytes(32), "one"u8.ToArray(), TestContext.Current.CancellationToken);

        await Assert.ThrowsAnyAsync<CryptographicException>(() => kek.UnwrapAsync("kek-1", wrapped, "two"u8.ToArray(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Static_policy_is_deny_by_default_and_a_null_name_covers_the_scope()
    {
        var caller = Principal.Service("gateway");
        var scope = Scope.Install("main");
        var purpose = new SecretPurpose("gateway.call");
        var policy = new StaticSecretPolicy([
            new SecretGrant(caller.ToString(), ScopeKeys.Of(scope), null, purpose),
        ]);

        Assert.True(await policy.AllowsAsync(caller, scope, new SecretName("any.name"), purpose, TestContext.Current.CancellationToken));
        Assert.False(await policy.AllowsAsync(Principal.Service("other"), scope, null, purpose, TestContext.Current.CancellationToken));
        Assert.False(await policy.AllowsAsync(caller, Scope.Tenant("acme"), null, purpose, TestContext.Current.CancellationToken));
        Assert.False(await StaticSecretPolicy.DenyAll.AllowsAsync(caller, scope, null, purpose, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Static_policy_limits_a_named_grant_to_that_secret()
    {
        var caller = Principal.Service("gateway");
        var scope = Scope.Install("main");
        var purpose = new SecretPurpose("gateway.call");
        var policy = new StaticSecretPolicy([
            new SecretGrant(caller.ToString(), ScopeKeys.Of(scope), new SecretName("only.this"), purpose),
        ]);

        Assert.True(await policy.AllowsAsync(caller, scope, new SecretName("only.this"), purpose, TestContext.Current.CancellationToken));
        Assert.False(await policy.AllowsAsync(caller, scope, new SecretName("not.this"), purpose, TestContext.Current.CancellationToken));
    }
}
