# auth-event_driven

Event-driven variant of the authentication service. It implements the shared
`auth-api` contract through `MfaCapableAuthService`, so it can run the common
authentication and MFA contract suites and the shared benchmarks.

**Scope of this module:** registration, password login with MFA, access-token
verification, refresh-token rotation, logout, and authorization through the
shared RBAC service. The MFA code is sent through an injected callback; it is
not included in published events.

## Structure

```
com.saps.auth.eventdriven
├── Demo                              composition root and executable demo
├── data/
│   ├── User                          stored user data
│   ├── UserRepository                user storage contract
│   └── InMemoryUserRepository        concurrent in-memory storage
└── service/
    └── EventDrivenAuthService        auth use cases and event publication
```

```mermaid
flowchart LR
    demo["Demo"] --> service["EventDrivenAuthService<br/>MfaCapableAuthService"]
    service --> users["InMemoryUserRepository"]
    service --> hasher["PasswordHasher"]
    service --> tokens["TokenService"]
    service -->|publish AuthEvent| bus(("SimpleEventBus"))
    service -->|username, code| delivery["MFA code callback"]
    bus --> role["DefaultRoleAssigner"]
    role --> assignments["Role assignments"]
    bus --> observer["Independent event observer"]
    authorization["RbacAuthorizationService"] --> assignments
```

The demo is the composition root. The service publishes facts to the shared
synchronous event bus. Consumers react independently: for example,
`DefaultRoleAssigner` assigns the default USER role after `UserRegistered`.
MFA code delivery is a separate callback so that the code itself is never put
in an event.

## Events

`EventDrivenAuthService` publishes the shared `AuthEvent` types:

| Event | Published when |
|---|---|
| `UserRegistered` | A new user is stored. |
| `MfaChallengeIssued` | Registration or login creates a challenge and delivers its code. |
| `MfaCodeResent` | An existing challenge receives a replacement code. |
| `LoginFailed` | Credentials are invalid, or an MFA code is wrong or expired. |
| `LoginSucceeded` | A valid MFA challenge is completed. |
| `SessionRefreshed` | A refresh token is successfully rotated. |
| `SessionLoggedOut` | A session is logged out. |

Events contain usernames, failure reasons where applicable, and timestamps;
they never contain passwords, tokens, or MFA codes.

## Use cases

| Operation | Behavior |
|---|---|
| `register` | Validates the username and minimum eight-character password, hashes the password, stores the user if the name is available, publishes `UserRegistered`, then issues and delivers an MFA challenge. |
| `login` | Validates credentials and publishes `LoginFailed` on invalid credentials. On success, returns an unexpired challenge sent at registration if available; otherwise issues a new challenge. No session is created yet. |
| `completeMfa` | Validates the challenge and code, checks expiry and compares the code in constant time. The challenge is removed atomically on success so it can be used only once; then a session is issued and `LoginSucceeded` is published. |
| `resendMfa` | Replaces the code and expiry for an existing challenge (including an expired challenge), publishes `MfaCodeResent`, and delivers the replacement code. |
| `refresh` | Consumes an unexpired refresh token, revokes its access token, issues a new session, and publishes `SessionRefreshed`. |
| `logout` | Invalidates the access token and removes the refresh session. Repeating logout for an already-revoked session has no effect. |
| `verify` | Verifies the token and rejects access tokens revoked by refresh or logout. |

MFA codes are six random digits generated with `SecureRandom` and expire after
15 seconds. Access tokens last 15 minutes; refresh tokens last 30 days.

## Run

Requires JDK 17+ and Maven. From the repository root:

```bash
mvn -q install
mvn -q -pl auth-event_driven exec:java
```

The demo checks registration and default-role assignment, invalid and resent
MFA codes, successful login, authorization, refresh rotation, logout, and
authentication failure. It prints the events observed by the event bus.

## Tests

Run the module tests from the repository root:

```bash
mvn -q -pl auth-event_driven test
```

| Test class | What it checks |
|---|---|
| `EventDrivenContractTest` | Runs the shared `AuthService` contract, completing MFA when it opens a session. |
| `EventDrivenMfaContractTest` | Runs the shared MFA contract, including code delivery, registration challenge reuse, invalid and expired codes, single use, and resend behavior. |

The MFA fixture captures delivered codes through the same callback provided
to the service; the tests use the shared mutable clock to verify expiry without
sleeping.
