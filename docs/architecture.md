# Architecture

Diagrams of the four variants. Green boxes belong to the variant, grey boxes are shared components from `auth-support`.

## 1. Modules

Every variant implements the same `auth-api` contract, so the same tests and benchmarks can run against all of them.

```mermaid
flowchart LR
    classDef done fill:#E6F4F1,stroke:#0E7C66,color:#132033

    api["<b>auth-api</b><br/>AuthService, MfaCapableAuthService,<br/>AuthorizationService, DTOs, AuthFailure"]:::done
    support["<b>auth-support</b><br/>hashing and token strategies,<br/>event bus, RBAC"]:::done
    layered["<b>auth-layered</b><br/>layered variant + demo"]:::done
    evt["<b>auth-event_driven</b><br/>MFA-capable variant + demo"]:::done
    god["<b>auth-godclass</b><br/>god-class baseline + demo"]:::done
    hex["<b>auth-hexagonal</b><br/>hexagonal variant + demo"]:::done
    tests["<b>auth-contract-tests</b><br/>the same behavior tests<br/>for every variant"]:::done
    bench["<b>auth-benchmarks</b><br/>same workload<br/>for every variant"]:::done

    support --> api
    layered --> support
    evt --> support
    god --> api
    hex --> support
    tests --> api
    bench --> god & layered & hex & evt
```

Arrows point from a module to the module it depends on. The contract tests know only `auth-api`; every variant uses them as a test dependency and builds its own service, so the same suite runs unchanged on all of them. The benchmarks build the four variants in one place (`Variant`) and then call them only through `AuthService`. The god class does not use `auth-support`, because its purpose is to concentrate the logic in one place; it has its own copy of the same hashing and token algorithms, so that performance stays comparable.

## 2. Layered variant (implemented)

```mermaid
flowchart TB
    classDef done fill:#E6F4F1,stroke:#0E7C66,color:#132033
    classDef shared fill:#F2F5F7,stroke:#5B6675,color:#132033

    subgraph presentation["Presentation"]
        demo["Demo<br/>console UI and composition root:<br/>creates and wires all objects"]:::done
    end
    subgraph service["Service layer"]
        svc["LayeredAuthService<br/>implements MfaCapableAuthService"]:::done
    end
    subgraph data["Data layer"]
        repo["UserRepository<br/>InMemoryUserRepository"]:::done
    end
    subgraph supportmod["auth-support (shared)"]
        hasher["PasswordHasher<br/>Sha256SaltedHasher"]:::shared
        tokens["TokenService<br/>HmacTokenService"]:::shared
        bus["AuthEventPublisher<br/>SimpleEventBus"]:::shared
        assigner["DefaultRoleAssigner<br/>event listener"]:::shared
        assignments["RoleAssignmentRepository<br/>InMemoryRoleAssignmentRepository"]:::shared
        roles["RoleRepository<br/>InMemoryRoleRepository"]:::shared
        rbac["RbacAuthorizationService<br/>implements AuthorizationService"]:::shared
    end

    demo -->|"register, login, completeMfa,<br/>resendMfa, verify, refresh, logout"| svc
    demo -->|"isAllowed"| rbac
    svc --> repo
    svc --> hasher
    svc --> tokens
    svc -->|"publish events"| bus
    bus -->|"UserRegistered"| assigner
    assigner -->|"assign USER role"| assignments
    rbac -->|"rolesOf"| assignments
    rbac -->|"findByName"| roles
```

The demo also wraps the event publisher so that every event is appended to `auth-events.log`, and it supplies the MFA code delivery callback: the callback stores the code and the demo prints it.

## 3. Design patterns in the current code

```mermaid
classDiagram
    direction LR
    class MfaCapableAuthService {
        <<interface>>
        +completeMfa(request) AuthSession
        +resendMfa(challengeToken) MfaRequired
    }
    class LayeredAuthService
    class UserRepository {
        <<interface>>
        +findByUsername(username) Optional~User~
        +saveIfAbsent(user) boolean
    }
    class InMemoryUserRepository
    class PasswordHasher {
        <<interface>>
        +hash(password) String
        +verify(password, storedHash) boolean
    }
    class Sha256SaltedHasher
    class TokenService {
        <<interface>>
        +issue(username) AuthToken
        +verify(token) Identity
    }
    class HmacTokenService
    class AuthEventPublisher {
        <<interface>>
        +publish(event)
    }
    class SimpleEventBus {
        +subscribe(listener)
    }
    class AuthEventListener {
        <<interface>>
        +onEvent(event)
    }
    class DefaultRoleAssigner

    MfaCapableAuthService <|.. LayeredAuthService : Service Layer
    LayeredAuthService --> UserRepository : Repository
    UserRepository <|.. InMemoryUserRepository
    LayeredAuthService --> PasswordHasher : Strategy
    PasswordHasher <|.. Sha256SaltedHasher
    LayeredAuthService --> TokenService : Strategy
    TokenService <|.. HmacTokenService
    LayeredAuthService --> AuthEventPublisher : Observer
    AuthEventPublisher <|.. SimpleEventBus
    SimpleEventBus o-- AuthEventListener : subscribers
    AuthEventListener <|.. DefaultRoleAssigner
```

All collaborators are passed to `LayeredAuthService` through its constructor (dependency injection); `Demo` is the composition root.

## 4. Login with MFA (layered variant)

```mermaid
sequenceDiagram
    autonumber
    actor C as Client (Demo)
    participant S as LayeredAuthService
    participant R as UserRepository
    participant H as PasswordHasher
    participant T as TokenService
    participant B as AuthEventPublisher

    C->>S: login(username, password)
    S->>R: findByUsername(username)
    opt user exists
        S->>H: verify(password, passwordHash)
    end
    alt invalid credentials
        S->>B: publish(LoginFailed)
        S-->>C: AuthException(INVALID_CREDENTIALS)
    else valid credentials
        S->>B: publish(MfaChallengeIssued)
        S-->>C: MfaRequired(challengeToken, expiresAt)
        Note over C,S: 6-digit code delivered out of band, valid for 15 s
        C->>S: completeMfa(challengeToken, code)
        Note over S: checks expiry and code,<br/>then removes the challenge (single use)
        S->>B: publish(LoginSucceeded)
        S->>T: issue(username)
        S-->>C: AuthSession(access token, refresh token)
        C->>S: verify(access token)
        S->>T: verify(token)
        S-->>C: Identity
    end
```

If a challenge issued at registration is still valid, `login` returns that challenge instead of issuing a new one (no new `MfaChallengeIssued` event).

## 5. The other variants

Each of them first implemented the base `AuthService`, without MFA. MFA is change request CR2 and was added in a separate pull request, so that the cost of the change could be measured.

### 5.1 God class (anti-pattern baseline, with MFA)

A single class that implements the shared contract, so the same tests and benchmarks apply. Details: [`auth-godclass-readme.md`](../auth-godclass/auth-godclass-readme.md).

```mermaid
flowchart LR
    classDef done fill:#E6F4F1,stroke:#0E7C66,color:#132033
    client["Demo, tests, benchmarks"] --> god["<b>AuthManager</b> (god class)<br/>implements MfaCapableAuthService<br/>and AuthorizationService<br/><br/>hard-coded algorithms<br/>singleton with global state<br/>one large if/else<br/>role checks in several places"]:::done
```

### 5.2 Hexagonal (ports and adapters, with MFA)

The outbound ports belong to the core: the core defines them and depends only on them. Each dotted arrow points from an adapter to the port it implements. Details: [`auth-hexagonal-readme.md`](../auth-hexagonal/auth-hexagonal-readme.md).

```mermaid
flowchart LR
    classDef done fill:#E6F4F1,stroke:#0E7C66,color:#132033

    subgraph driving["Driving adapters"]
        cli["HexagonalDemo"]:::done
        tst["Contract tests"]:::done
        jmh["Benchmarks"]:::done
    end
    subgraph core["Application core"]
        inport["Inbound port<br/>MfaCapableAuthService"]:::done
        usecases["AuthApplicationService<br/>register, login, completeMfa,<br/>resendMfa, verify, refresh, logout"]:::done
        subgraph outports["Outbound ports"]
            store["UserStore"]:::done
            hashp["PasswordHashing"]:::done
            tokp["TokenIssuer"]:::done
            sess["SessionStore"]:::done
            evp["EventSink"]:::done
            chal["MfaChallengeStore"]:::done
            mfap["MfaCodeSender"]:::done
        end
    end
    subgraph driven["Driven adapters"]
        mem["InMemoryUserStore"]:::done
        sha["Sha256HashingAdapter"]:::done
        hmac["HmacTokenAdapter"]:::done
        ses["InMemorySessionStore"]:::done
        ebus["EventBusSink"]:::done
        cha["InMemoryMfaChallengeStore"]:::done
        con["CallbackMfaCodeSender"]:::done
    end

    cli --> inport
    tst --> inport
    jmh --> inport
    inport --> usecases
    usecases --> store & hashp & tokp & sess & evp & chal & mfap
    store ~~~ mem
    hashp ~~~ sha
    tokp ~~~ hmac
    sess ~~~ ses
    evp ~~~ ebus
    chal ~~~ cha
    mfap ~~~ con
    mem -.-> store
    sha -.-> hashp
    hmac -.-> tokp
    ses -.-> sess
    ebus -.-> evp
    cha -.-> chal
    con -.-> mfap
```

### 5.3 Event-driven (implemented with MFA)

```mermaid
flowchart LR
    classDef done fill:#E6F4F1,stroke:#0E7C66,color:#132033
    classDef shared fill:#F2F5F7,stroke:#5B6675,color:#132033

    client["Demo"] --> handlers["<b>EventDrivenAuthService</b><br/>register, login, MFA,<br/>verify, refresh, logout"]:::done
    handlers -->|"UserRegistered, MfaChallengeIssued,<br/>MfaCodeResent, LoginFailed,<br/>LoginSucceeded, SessionRefreshed,<br/>SessionLoggedOut"| bus(("SimpleEventBus")):::shared
    bus --> roles["DefaultRoleAssigner"]:::shared
    bus --> audit["Independent event observer"]:::done
    handlers -->|"challenge code callback"| delivery["Demo code delivery"]:::done
```

The demo wires a default-role consumer, an independent event observer, and a code
delivery callback. MFA codes are delivered through that callback and are not included
in published events. Event delivery currently uses the synchronous `SimpleEventBus`
from `auth-support`.
