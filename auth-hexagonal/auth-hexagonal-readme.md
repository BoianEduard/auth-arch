# auth-hexagonal

Hexagonal (ports and adapters) variant of the authentication service. It implements the shared `auth-api` contract, so the same contract tests and benchmarks can run against it as against the other variants.

**Scope of this module (M2, base):** register, login, refresh (single-use rotation), logout and token verification, **without MFA**. MFA is change request CR2 and is added later in a separate pull request, so that its cost can be measured on a clean baseline. Authorization (RBAC) is the shared `RbacAuthorizationService` from `auth-support`, as in the layered variant.

## Structure

```
com.saps.auth.hexagonal
├── HexagonalAuthFactory              composition root (the only class that knows core + adapters)
├── application/                      THE CORE
│   ├── AuthApplicationService        use cases; implements the inbound port AuthService
│   ├── domain/                       User, RefreshSession
│   └── port/out/                     outbound ports, owned by the core
│       ├── UserStore
│       ├── PasswordHashing
│       ├── TokenIssuer
│       ├── SessionStore
│       └── EventSink
└── adapter/
    ├── in/   HexagonalDemo           driving adapter (scripted console demo)
    └── out/  InMemoryUserStore, InMemorySessionStore,
              Sha256HashingAdapter, HmacTokenAdapter, EventBusSink
```

```mermaid
flowchart LR
    subgraph driving["Driving adapters"]
        demo["HexagonalDemo"]
        tests["Contract tests / benchmarks"]
    end
    subgraph core["Application core"]
        inport["AuthService<br/>(inbound port, from auth-api)"]
        svc["AuthApplicationService"]
        subgraph ports["Outbound ports"]
            us["UserStore"]
            ph["PasswordHashing"]
            ti["TokenIssuer"]
            ss["SessionStore"]
            es["EventSink"]
        end
    end
    subgraph driven["Driven adapters"]
        ius["InMemoryUserStore"]
        hash["Sha256HashingAdapter"]
        tok["HmacTokenAdapter"]
        iss["InMemorySessionStore"]
        bus["EventBusSink"]
    end
    subgraph support["auth-support (shared)"]
        sha["Sha256SaltedHasher"]
        hmac["HmacTokenService"]
        sb["SimpleEventBus"]
    end

    demo --> inport
    tests --> inport
    inport --> svc
    svc --> us & ph & ti & ss & es
    ius -.implements.-> us
    hash -.implements.-> ph
    tok -.implements.-> ti
    iss -.implements.-> ss
    bus -.implements.-> es
    hash --> sha
    tok --> hmac
    bus --> sb
```

Dotted arrows: an adapter implements a port. Solid arrows: a call or dependency. Every dependency of the core points at an interface that the core itself defines.

## The central rule

`application` imports only `auth-api` and the JDK. It never imports `auth-support` or anything under `adapter`. Check it with:

```bash
grep -rn "auth.support\|hexagonal.adapter" auth-hexagonal/src/main/java/com/saps/auth/hexagonal/application
```

Only a comment line in `AuthApplicationService` should match. This rule is what makes the core testable without infrastructure (hypothesis H2) and what keeps adapter changes local (H1).

## Ports

| Port | Responsibility | Default adapter |
|---|---|---|
| `UserStore` | find a user by name; save a user only if the name is free | `InMemoryUserStore` |
| `PasswordHashing` | hash a password; verify a password against a stored hash | `Sha256HashingAdapter` (wraps the shared `Sha256SaltedHasher`) |
| `TokenIssuer` | issue and verify access tokens | `HmacTokenAdapter` (wraps the shared `HmacTokenService`) |
| `SessionStore` | live refresh sessions and revoked access tokens | `InMemorySessionStore` |
| `EventSink` | report what happened (registered, login succeeded/failed, refreshed, logged out) | `EventBusSink` (publishes shared `AuthEvent`s) |

Design notes:

- **`SessionStore` is a port.** In the layered variant the refresh sessions and the revoked-token set are fields of the service class. Here the core only sees an interface, so the storage can change without touching the use cases. The cost is one more interface and one more indirection on `verify`, `refresh` and `logout`, which is relevant for H3.
- **`EventSink` has one method per fact instead of taking an `AuthEvent`.** `AuthEvent` lives in `auth-support`, and the core must not depend on it. `EventBusSink` translates each call into the matching `AuthEvent` and publishes it on the shared bus, so existing listeners (for example `DefaultRoleAssigner`) work unchanged. The core passes the timestamp, so the adapter needs no clock.
- **`Clock` is not a port.** It is injected directly (a `java.time.Clock`), as in the layered variant; a port would be artificial and tests can already pass a fixed clock.
- **`SessionStore.remove(key, expected)` is a compare-and-remove.** It keeps refresh-token rotation safe under concurrency: two threads using the same refresh token cannot both succeed.
- **The domain is deliberately thin** (`User`, `RefreshSession`). For a service this small, the hexagonal structure adds interfaces and wiring more than domain logic. This is a result to report, not a defect.
- **No `MfaCodeSender` port yet.** It is introduced by CR2, together with the MFA use cases.

## Use cases (all in `AuthApplicationService`)

| Operation | Behavior |
|---|---|
| `register` | validates input (non-blank username, password of at least 8 characters), hashes the password, saves the user if the name is free (`USER_ALREADY_EXISTS` otherwise), reports `userRegistered` |
| `login` | validates input; finds the user and verifies the hash; on failure reports `loginFailed` and throws `INVALID_CREDENTIALS` (same error for an unknown user and a wrong password); on success reports `loginSucceeded` and returns `LoginResult.Authenticated` with a new session |
| `refresh` | finds the session by refresh token (`INVALID_REFRESH_TOKEN`), rejects an expired one (`REFRESH_TOKEN_EXPIRED`), removes it atomically so the token is single-use, revokes the old access token, issues a new session, reports `sessionRefreshed` |
| `logout` | requires the full session pair; revokes the access token and removes the refresh session; idempotent for an already revoked session; reports `sessionLoggedOut` |
| `verify` | verifies the token with `TokenIssuer`, then rejects revoked tokens (`INVALID_TOKEN`) |

A session is an access token (15 minutes, from the shared `HmacTokenService`) plus a random UUID refresh token (30 days).

## Equivalence with the layered variant

The use-case logic was ported to keep behavior identical: the same validation rules, the same `AuthFailure` values, the same events, the same token lifetimes. The only intended differences are structural (where state lives and how collaborators are reached), which is what the study measures.

Two known limitations from the M1 review are **kept as in the layered variant**, because the expected behavior has to be settled for all variants at once before the measurements:

- for an unknown username the password hash is not computed (a timing difference compared with a wrong password);
- `logout` with a valid access token and an unknown refresh token revokes only the access token.

## Run

Requires JDK 17+ and Maven. From the repository root:

```bash
mvn -q install
mvn -q -pl auth-hexagonal exec:java
```

The demo registers `alice` (promoted to ADMIN by hand) and `bob` (USER through the `UserRegistered` event), logs both in, checks permissions, rotates the refresh token, logs out, and finally shows a failed login. Each step prints the events that reached the shared bus.

Expected highlights:

```
alice profile:read -> true
alice users:manage -> true
old access token -> INVALID_TOKEN
reused refresh token -> INVALID_REFRESH_TOKEN
after logout -> INVALID_TOKEN
bob profile:read -> true
bob users:manage -> false
failed = INVALID_CREDENTIALS
```

## Obtaining the service from code

Tests and benchmarks should go through the factory, which wires the in-memory adapters, the shared strategies and a fresh random token secret:

```java
AuthService auth = HexagonalAuthFactory.create(clock);                 // events discarded
AuthService auth = HexagonalAuthFactory.create(clock, eventPublisher); // events published
```

## Tests

Run them with:

```bash
mvn -q -pl auth-hexagonal test
```

| Test class | What it checks |
|---|---|
| `AuthApplicationServiceTest` | the core in isolation: every outbound port is a small hand-written fake (`src/test/.../testsupport`), and a `MutableClock` moves time by hand, so expiry is tested without sleeping. Covers register, login, verify, refresh (rotation, single use, expiry) and logout (idempotence, mismatched pair, incomplete session) |
| `InMemoryUserStoreTest`, `InMemorySessionStoreTest` | adapter behavior, including the atomic compare-and-remove used by refresh rotation |
| `EventBusSinkTest` | each fact reported by the core becomes the matching shared `AuthEvent` |
| `HexagonalAuthFactoryTest` | smoke test of the wired variant with the real adapters and shared strategies |

No mocking library is used: the fakes are a few lines each, which is itself a data point for H2 (test setup cost of the core). The shared contract suite, which runs the same scenarios on every variant, is a separate pull request.

## Planned in this variant

- MFA as change request CR2 (new `MfaCodeSender` port, MFA use cases, `MfaCapableAuthService`), in a separate pull request.
- Participation in the shared contract suite through `HexagonalAuthFactory`.