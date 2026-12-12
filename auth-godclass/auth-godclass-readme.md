# auth-godclass

God-class baseline: the anti-pattern that the layered, hexagonal and event-driven variants are compared with. `AuthManager` implements the shared `auth-api` contract, so the same tests and benchmarks can run against it.

**Scope of this module (M2, base):** register, login, refresh (single-use rotation), logout, token verification and role checks, **without MFA**. MFA is change request CR2 and comes in a separate pull request, as for the other variants.

## What is wrong with it, on purpose

These are the problems named in the original project plan.

| Problem | Where | What it makes harder |
|---|---|---|
| One class does everything | `AuthManager`: validation, users, roles, sessions, hashing, tokens, permissions | every change request edits the same file |
| One large if/else | `handle(action, first, second)`: one branch per operation, `Object` arguments and casts | a new operation means a new branch, and the compiler cannot check the argument types |
| Hard-coded algorithms | SHA-256 in the `register` and `login` branches, HMAC in `newSession` and `readToken`; the secret and the lifetimes are constants | a new hashing algorithm has to be added in both branches; tests cannot replace the cryptography |
| Singleton with global state | `getInstance()` and the maps behind it | tests and benchmarks must call `reset(clock)`; two configurations cannot exist in the same JVM |
| Role checks in several places | default role in `register`, permissions in `isAllowed`, accepted role names in `assignRole` | a new role or permission touches several branches |

## What is kept equal

Only the structure is bad. A baseline that was also slow or incorrect would not tell us anything about the architecture, so these are the same as in the other variants:

- validation rules, `AuthFailure` values and error messages;
- algorithms and formats: salted SHA-256 (`sha256$salt$hash`) and HMAC-SHA256 tokens (`v2|user|expiry|uuid`);
- lifetimes: 15 minutes for the access token, 30 days for the refresh token;
- concurrent maps and the atomic removal that makes a refresh token single-use.

Two differences follow from the structure: no events are published (the default role is assigned directly in `register`), and the module depends only on `auth-api`, not on `auth-support`.

The limitations found in the M1 review are kept as in the other variants until the team settles them for all variants at once: revoked access tokens are never removed, an unknown username is answered faster than a wrong password, and logout with an unknown refresh token revokes only the access token.

## Run

```bash
mvn -q install
mvn -q -pl auth-godclass exec:java
```

## Obtaining the service from code

```java
AuthManager auth = AuthManager.getInstance();
auth.reset(clock);   // starts again with empty state
```

## Tests

`AuthManagerTest` covers the authentication operations, the role checks and the shared state. Nothing inside the class can be replaced, so every test runs the real hashing and token code and has to reset the singleton first.
