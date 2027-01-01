# Encrypted Texts (`Fbmcp.Auth.Keys`, `Fbmcp.Auth.Database/Sealing`)

A service keeps personal details encrypted in its database, with a key of its own for each owner. The keys are in the key service (OpenBao) of `fbmcp-docker`. A copy of the database alone opens nothing.

## Key Service Client (`Fbmcp.Auth.Keys`)

`KeyStoreOptions.Read` needs these settings and refuses to start without one of them:

| Setting | What it is |
| --- | --- |
| `Keys:Url` | The `https://` address |
| `Keys:Account` | The service's name there, and the place of its keys |
| `Service:Certificates` | The service's certificate signs it in, and the key service must show one of the same installation ([service-identity.md](./service-identity.md)) |

- `KeyStore` reads, adds, replaces and removes values as that account. When the key service cannot be asked, it throws `KeysUnavailableException`.
- `OwnerKeys` finds and makes the keys of owners. It keeps a key in memory for 12 hours. When two copies of a service make a key for the same owner at once, both get the first one.
- `OwnerKey` derives two keys from the stored one: one for AES-256-GCM, one for HMAC-SHA256.

An encrypted text starts with `e1:`. It opens only with the key of its owner and in its own table, column and row. A text that someone copied to another place in the database does not open.

`Fingerprint` makes the same value from the same text, only within one owner. A service finds a returning guest with it, without storing the phone number, email or name.

## In a Database Model

- A property of type `Sealed` is an encrypted text. The model calls `UseSealed()` and `AddOwnerKeys()`, and the service `AddSealing(config)`.
- Texts are encrypted when a row is saved, and opened when `Sealed.Text` is read. `Sealed.ToString()` never shows the text, so a log does not either.
- The database cannot search, sort or compare such a column.
- `SealAsync` and `OwnerKeyAsync` are for statements that do not go through `SaveChanges`.
- When a row goes to another owner, everything in it is encrypted again with that owner's key. `GiveTextsAsync` does it for many rows at once, in the caller's transaction.
- `owner_keys` holds a mark of each owner's key. If the key service has lost a key or has another one, the service fails instead of making a second key.

When the key service is needed and away, a request ends with `503` (`KeysProblem`).

## The Setup Step

For a model with encrypted texts, `migrate` ([database-row-rules.md](./database-row-rules.md)) also does this:

1. It stops when the database knows owners' keys and the key service has none of them.
2. In one transaction it encrypts what is still readable, reads all of it back with keys asked anew, and compares it. Then it adds a `CHECK` to each column that refuses readable text.
3. It writes the tables anew (`VACUUM FULL`), so that no readable copy stays in their files. PostgreSQL's log and older backups still have one until they expire.

If something fails before the transaction ends, everything stays as it was.

## Tests

`tests/Fbmcp.Auth.Tests/KeyTests.cs` runs against the real key service, started with `scripts/test-key-service.sh start` of `fbmcp-docker`. The tests of `fbmcp-crud` cover the database part.
