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

Requires .NET 11 (see `global.json`). `Cdax.Core` supplies `Principal` and `Scope` and is referenced as a sibling project, so clone through the catalogue with submodules: `git clone --recurse-submodules https://github.com/codex-alchemist-dev/Cdax.Modules.git`, then build `modules/Module.Aludel`.

## Licence

AGPL-3.0-only. See `LICENSE`.
