namespace Cdax.Aludel;

/// <summary>
/// Wraps and unwraps scope data keys under a key-encryption key (KEK). Custody is behind this interface:
/// the software provider is for tests and host-supplied keys, and Platform providers (DPAPI, TPM, OpenBao, keyring) plug in later
///.
/// </summary>
public interface IKekProvider
{
    /// <summary>Id of the KEK new wraps use. It is stored beside each wrapped key so old wraps stay openable after rotation.</summary>
    string CurrentKeyId { get; }

    Task<ReadOnlyMemory<byte>> WrapAsync(ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> associatedData, CancellationToken ct);

    Task<ReadOnlyMemory<byte>> UnwrapAsync(string keyId, ReadOnlyMemory<byte> wrapped, ReadOnlyMemory<byte> associatedData, CancellationToken ct);
}
