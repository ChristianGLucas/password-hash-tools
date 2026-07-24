# password-hash-tools

Composable Axiom password-storage hashing nodes wrapping BSD-3-Clause [`golang.org/x/crypto`](https://pkg.go.dev/golang.org/x/crypto) — memory-hard and iterated key-derivation functions for hashing and verifying passwords (Argon2id per RFC 9106, bcrypt, scrypt per RFC 7914, and PBKDF2-HMAC per RFC 8018), plus PHC-string inspection and a needs-rehash cost-upgrade check.

## Use it from your agent or app

Every node in this package is a **live, auto-scaling API endpoint** on the
[Axiom](https://axiomide.com) marketplace — call it from an AI agent or your
own code, with nothing to self-host.

**📦 See it on the marketplace:**
https://dev.axiomide.com/marketplace/christiangeorgelucas/password-hash-tools@0.1.0

**Hook it up to an AI agent (MCP).** Add Axiom's hosted MCP server to any MCP
client and every node becomes a typed tool your agent can call — search the
catalog, inspect a schema, and invoke it directly.

```bash
# Claude Code
claude mcp add --transport http axiom https://api.axiomide.com/mcp \
  --header "Authorization: Bearer $AXIOM_API_KEY"
```

Claude Desktop, Cursor, or any config-based client:

```json
{
  "mcpServers": {
    "axiom": {
      "type": "http",
      "url": "https://api.axiomide.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_AXIOM_API_KEY" }
    }
  }
}
```

**Call it from the CLI.**

```bash
axiom invoke christiangeorgelucas/password-hash-tools/HashArgon2id --input '{"password":"correct horse battery staple","salt":"YXhpb21wd2hhc2hzYWx0MQ==","salt_encoding":"base64","memory_kib":65536,"iterations":3,"parallelism":4,"key_len":32}'
```

**Call it over HTTP.**

```bash
curl -X POST https://api.axiomide.com/invocations/v1/nodes/christiangeorgelucas/password-hash-tools/0.1.0/HashArgon2id \
  -H "Authorization: Bearer $AXIOM_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"password":"correct horse battery staple","salt":"YXhpb21wd2hhc2hzYWx0MQ==","salt_encoding":"base64","memory_kib":65536,"iterations":3,"parallelism":4,"key_len":32}'
```

### Get started free

Install the CLI:

```bash
# macOS / Linux — Homebrew
brew install axiomide/tap/axiom

# macOS / Linux — install script
curl -fsSL https://raw.githubusercontent.com/AxiomIDE/axiom-releases/main/install.sh | sh
```

**Windows:** download the `windows/amd64` `.zip` from the
[releases page](https://github.com/AxiomIDE/axiom-releases/releases), unzip
it, and put `axiom.exe` on your `PATH`.

Then `axiom version` to verify, `axiom login` (GitHub or Google) to
authenticate, and create an API key under **Console → API Keys**. Docs and
sign-up at **[axiomide.com](https://axiomide.com)**.

## What this is (and isn't)

Four independent password-storage KDFs, each with a `Hash*`/`Verify*` node
pair, plus a unified `Verify`, a `ParsePhcString` inspector, and a
`NeedsRehash` cost-upgrade check. Verification is constant-time throughout.
Hashing is deterministic given the same password, salt, and cost parameters
— **except bcrypt**, which generates its own random salt internally (the
reference algorithm gives callers no salt-injection point), so repeated
`HashBcrypt` calls with the same password produce different hash strings;
`VerifyBcrypt` against any of them still succeeds.

This package is **not**:
- [`hash-tools`](https://github.com/ChristianGLucas/hash-tools) — general-purpose
  cryptographic digests/HMAC/HKDF (fast, unsalted, not for password storage).
- [`password-strength-tools`](https://github.com/ChristianGLucas/password-strength-tools)
  — zxcvbn strength *estimation* only; it never hashes anything.

## Nodes

| Node | Input → Output | What it does |
|---|---|---|
| `HashArgon2id` | `HashArgon2IdInput` → `PasswordHash` | Hash a password with Argon2id (RFC 9106). Returns a standard PHC string. |
| `VerifyArgon2id` | `VerifyInput` → `VerifyResult` | Check a password against a stored Argon2id PHC string. |
| `HashBcrypt` | `HashBcryptInput` → `PasswordHash` | Hash a password with bcrypt. Returns the native `$2a$...` crypt string. |
| `VerifyBcrypt` | `VerifyInput` → `VerifyResult` | Check a password against a stored bcrypt hash string. |
| `HashScrypt` | `HashScryptInput` → `PasswordHash` | Hash a password with scrypt (RFC 7914). Returns this package's own PHC-style string. |
| `VerifyScrypt` | `VerifyInput` → `VerifyResult` | Check a password against a stored scrypt hash string. |
| `HashPbkdf2` | `HashPbkdf2Input` → `PasswordHash` | Hash a password with PBKDF2-HMAC (RFC 8018). Returns this package's own PHC-style string. |
| `VerifyPbkdf2` | `VerifyInput` → `VerifyResult` | Check a password against a stored PBKDF2-HMAC hash string. |
| `Verify` | `VerifyInput` → `VerifyResult` | Auto-detect the algorithm from the hash string's prefix and verify. |
| `ParsePhcString` | `ParsePhcStringInput` → `PhcInfo` | Inspect a stored hash string's algorithm, cost parameters, and salt. |
| `NeedsRehash` | `NeedsRehashInput` → `NeedsRehashResult` | Decide whether a stored hash's cost parameters have fallen below a current target. |

Full field-level documentation is in `messages/messages.proto` and on the
marketplace listing.

## License

MIT — see [LICENSE](LICENSE). Built for the [Axiom](https://axiomide.com)
marketplace. `golang.org/x/crypto` is BSD-3-Clause.
