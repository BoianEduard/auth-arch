# auth-contract-tests

One suite of behavior tests, written only against `auth-api`, that every variant runs. If all variants pass it, they do the same thing from the client's point of view, and the measurements compare structure instead of different behavior.

| Class | Role |
|---|---|
| `AuthServiceContractTest` | the 18 shared scenarios: register, login, verify, refresh (rotation, expiry, one winner among concurrent calls) and logout |
| `AuthFixture` | what a variant provides: its configured service and, if login needs a second factor, how to complete it |
| `MutableClock` | a clock moved by hand, so expiry is tested without sleeping |

## Connect a variant

1. In the variant's `pom.xml`, add the suite as a test dependency. Surefire has to be 3.x to run JUnit 5 tests (see `auth-layered/pom.xml`).

   ```xml
   <dependency>
       <groupId>com.saps.auth</groupId>
       <artifactId>auth-contract-tests</artifactId>
       <version>${project.version}</version>
       <scope>test</scope>
   </dependency>
   ```

2. In the variant's `src/test`, extend the suite and build the service with the given clock:

   ```java
   class HexagonalContractTest extends AuthServiceContractTest {

       @Override
       protected AuthFixture createFixture(Clock clock) {
           AuthService auth = HexagonalAuthFactory.create(clock);
           return () -> auth;
       }
   }
   ```

   A variant with MFA also overrides `AuthFixture.openSession`; `LayeredContractTest` is the example.

The suite has no knowledge of the variants, so connecting one changes only that variant's module.

## Not covered

- **MFA.** It comes with change request CR2, as scenarios for `MfaCapableAuthService`.
- **Logout with a valid access token and an unknown refresh token.** The M1 review found that only the access token is revoked; the team has to settle the expected result first.
- **Events and roles.** They are not part of `AuthService`; each variant tests them in its own module.
