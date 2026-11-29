# Module.Aludel

Aludel is a secret store for .NET hosts: one data key per scope, wrapped by a key-encryption key (KEK), with every access checked and audited before any value moves.

## Packages

- `Cdax.Aludel.Abstractions`: contracts only (`ISecretStore`, `IKekProvider`, `ISecretPolicy`, `ISecretGate`, `ISecretAuditSink`, `ISecretRecordRepository`, value types).
- `Cdax.Aludel`: the store (`SecretStore`), AES-256-GCM sealing, the software KEK provider, a deny-by-default `StaticSecretPolicy`, and in-memory fakes under `Cdax.Aludel.Fakes`.

Providers (DPAPI, TPM, keyring, OpenBao, Postgres, managed databases) are separate modules and are not part of this repository.

## Rules

- Only host principals (`service` or `system` from `Cdax.Core`) may reach the store. Every other caller is denied and the denial is audited.
- Access order: caller kind, scope gate, policy for the purpose, audit write. A failed audit write stops the operation.
- Sealed records are bound to their scope, secret name, version and sealing domain. A copied record does not open.
- Crypto-erase destroys a scope's data key and its secrets.
- Plaintext values redact themselves in `ToString` and are zeroed on `Dispose`.

## Build

```
dotnet build Cdax.Aludel.slnx -c Release
dotnet test tests/Cdax.Aludel.Tests -c Release
dotnet format whitespace Cdax.Aludel.slnx --verify-no-changes
dotnet format style Cdax.Aludel.slnx --verify-no-changes
```

Requires .NET 11 (see `global.json`). `Cdax.Core` supplies `Principal` and `Scope` and is a git submodule under `external/Cdax.Core`. Clone with `git clone --recurse-submodules https://github.com/codex-alchemist-dev/module.aludel`, or run `git submodule update --init` after a plain clone.

## Cdax.Core path

`Cdax.Core` is referenced by `$(CdaxCorePath)`. It defaults to the submodule at `external/Cdax.Core`. A host that already builds Cdax.Core passes its own path as a global property:

```
dotnet build Cdax.Aludel.slnx -c Release -p:CdaxCorePath=/path/to/Cdax.Core.csproj
```

A value set in the host's own `Directory.Build.props` does not reach this module, so the host must pass it on the command line or in its build script.

## Licence

AGPL-3.0-only. See `LICENSE`.
