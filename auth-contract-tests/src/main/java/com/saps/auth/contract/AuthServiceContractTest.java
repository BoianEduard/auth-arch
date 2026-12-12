package com.saps.auth.contract;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The behavior that {@link AuthService} promises, checked in the same way for
 * every variant. A variant extends this class in its own module and implements
 * {@link #createFixture}.
 *
 * <p>The suite uses only auth-api. Lifetimes are read from the returned tokens,
 * so no variant constant is repeated here. MFA is covered separately, with
 * change request CR2. Logout with a valid access token and an unknown refresh
 * token is left out until the team settles the expected result.
 */
public abstract class AuthServiceContractTest {

    private static final String PASSWORD = "correct-horse";

    private MutableClock clock;
    private AuthFixture fixture;
    private AuthService auth;

    /** Builds the variant with no users; every expiry check has to use this clock. */
    protected abstract AuthFixture createFixture(Clock clock);

    @BeforeEach
    void createService() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        fixture = createFixture(clock);
        auth = fixture.service();
    }

    // ---- register ----

    @Test
    void registerRejectsInvalidInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.register(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> register(null, PASSWORD));
        assertFailure(AuthFailure.INVALID_INPUT, () -> register("  ", PASSWORD));
        assertFailure(AuthFailure.INVALID_INPUT, () -> register("alice", null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> register("alice", "1234567"));
    }

    @Test
    void registerAcceptsAPasswordOfEightCharacters() {
        register("alice", "12345678");

        assertDoesNotThrow(() -> fixture.openSession("alice", "12345678"));
    }

    @Test
    void registerRejectsATakenUsernameAndKeepsTheFirstPassword() {
        register("alice", PASSWORD);

        assertFailure(AuthFailure.USER_ALREADY_EXISTS, () -> register("alice", "another-password"));

        assertDoesNotThrow(() -> fixture.openSession("alice", PASSWORD));
        assertFailure(AuthFailure.INVALID_CREDENTIALS, () -> login("alice", "another-password"));
    }

    // ---- login ----

    @Test
    void loginRejectsMissingInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.login(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> login(null, PASSWORD));
        assertFailure(AuthFailure.INVALID_INPUT, () -> login("  ", PASSWORD));
        assertFailure(AuthFailure.INVALID_INPUT, () -> login("alice", null));
    }

    @Test
    void wrongPasswordAndUnknownUserCannotBeToldApart() {
        register("alice", PASSWORD);

        AuthException wrongPassword = assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> login("alice", "wrong-password"));
        AuthException unknownUser = assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> login("nobody", PASSWORD));

        assertEquals(wrongPassword.getMessage(), unknownUser.getMessage());
    }

    @Test
    void aFailedLoginDoesNotBlockTheNextOne() {
        register("alice", PASSWORD);
        assertFailure(AuthFailure.INVALID_CREDENTIALS, () -> login("alice", "wrong-password"));

        assertDoesNotThrow(() -> fixture.openSession("alice", PASSWORD));
    }

    @Test
    void everyLoginOpensItsOwnSession() {
        AuthSession first = registerAndOpenSession("alice");
        AuthSession second = fixture.openSession("alice", PASSWORD);

        assertNotEquals(first.accessToken().value(), second.accessToken().value());
        assertNotEquals(first.refreshToken().value(), second.refreshToken().value());

        auth.logout(first);
        assertEquals("alice", verify(second).username());
    }

    // ---- verify ----

    @Test
    void verifyReturnsTheUserTheTokenWasIssuedFor() {
        AuthSession alice = registerAndOpenSession("alice");
        AuthSession bob = registerAndOpenSession("bob");

        assertEquals(new Identity("alice", alice.accessToken().expiresAt()), verify(alice));
        assertEquals(new Identity("bob", bob.accessToken().expiresAt()), verify(bob));
    }

    @Test
    void verifyRejectsTokensThatWereNotIssued() {
        String token = registerAndOpenSession("alice").accessToken().value();

        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(null));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(""));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify("not-a-token"));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify("%%%.%%%"));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(withFirstCharacterChanged(token)));
    }

    @Test
    void anAccessTokenWorksUntilItExpires() {
        AuthToken token = registerAndOpenSession("alice").accessToken();

        clock.set(token.expiresAt().minusSeconds(1));
        assertEquals("alice", auth.verify(token.value()).username());

        clock.set(token.expiresAt());
        assertFailure(AuthFailure.TOKEN_EXPIRED, () -> auth.verify(token.value()));
    }

    // ---- refresh ----

    @Test
    void refreshRejectsMissingAndUnknownTokens() {
        Instant later = clock.instant().plus(Duration.ofDays(1));

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.refresh(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.refresh(new RefreshToken(null, later)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.refresh(new RefreshToken("  ", later)));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(new RefreshToken("unknown", later)));
    }

    @Test
    void refreshReplacesTheSession() {
        AuthSession first = registerAndOpenSession("alice");

        AuthSession second = auth.refresh(first.refreshToken());

        assertEquals("alice", verify(second).username());
        assertFailure(AuthFailure.INVALID_TOKEN, () -> verify(first));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(first.refreshToken()));
        assertDoesNotThrow(() -> auth.refresh(second.refreshToken()));
    }

    @Test
    void aRefreshTokenOutlivesTheAccessTokenAndThenExpires() {
        AuthSession first = registerAndOpenSession("alice");
        clock.set(first.accessToken().expiresAt());
        AuthSession second = auth.refresh(first.refreshToken());
        assertEquals("alice", verify(second).username());

        clock.set(second.refreshToken().expiresAt().minusSeconds(1));
        AuthSession third = auth.refresh(second.refreshToken());

        clock.set(third.refreshToken().expiresAt());
        assertFailure(AuthFailure.REFRESH_TOKEN_EXPIRED, () -> auth.refresh(third.refreshToken()));
    }

    @Test
    void onlyOneOfManyConcurrentRefreshesSucceeds() throws Exception {
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            for (int round = 0; round < 50; round++) {
                RefreshToken token = registerAndOpenSession("user-" + round).refreshToken();
                CountDownLatch start = new CountDownLatch(1);
                List<Future<Boolean>> attempts = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    attempts.add(pool.submit(() -> {
                        start.await();
                        try {
                            auth.refresh(token);
                            return true;
                        } catch (AuthException e) {
                            assertEquals(AuthFailure.INVALID_REFRESH_TOKEN, e.failure());
                            return false;
                        }
                    }));
                }
                start.countDown();

                int succeeded = 0;
                for (Future<Boolean> attempt : attempts) {
                    if (attempt.get(10, TimeUnit.SECONDS)) {
                        succeeded++;
                    }
                }
                assertEquals(1, succeeded, "a refresh token must work exactly once");
            }
        } finally {
            pool.shutdownNow();
        }
    }

    // ---- logout ----

    @Test
    void logoutInvalidatesBothTokens() {
        AuthSession session = registerAndOpenSession("alice");

        auth.logout(session);

        assertFailure(AuthFailure.INVALID_TOKEN, () -> verify(session));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(session.refreshToken()));
    }

    @Test
    void logoutCanBeRepeated() {
        AuthSession session = registerAndOpenSession("alice");
        auth.logout(session);

        assertDoesNotThrow(() -> auth.logout(session));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> verify(session));

        // still no effect when the access token has expired in the meantime
        clock.set(session.accessToken().expiresAt());
        assertDoesNotThrow(() -> auth.logout(session));
    }

    @Test
    void logoutRejectsTokensFromTwoDifferentSessions() {
        AuthSession alice = registerAndOpenSession("alice");
        AuthSession bob = registerAndOpenSession("bob");

        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN,
                () -> auth.logout(new AuthSession(alice.accessToken(), bob.refreshToken())));

        assertEquals("alice", verify(alice).username());
        assertEquals("bob", verify(bob).username());
        assertDoesNotThrow(() -> auth.refresh(bob.refreshToken()));
    }

    @Test
    void logoutRejectsAnIncompleteSession() {
        AuthSession session = registerAndOpenSession("alice");
        AuthToken access = session.accessToken();
        RefreshToken refresh = session.refreshToken();

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.logout(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.logout(new AuthSession(null, refresh)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.logout(new AuthSession(access, null)));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.logout(new AuthSession(new AuthToken(" ", access.expiresAt()), refresh)));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.logout(new AuthSession(access, new RefreshToken(" ", refresh.expiresAt()))));

        assertEquals("alice", verify(session).username());
    }

    // ---- helpers ----

    private void register(String username, String password) {
        auth.register(new RegisterRequest(username, password));
    }

    private void login(String username, String password) {
        auth.login(new LoginRequest(username, password, RequestContext.unknown()));
    }

    private AuthSession registerAndOpenSession(String username) {
        register(username, PASSWORD);
        return fixture.openSession(username, PASSWORD);
    }

    private Identity verify(AuthSession session) {
        return auth.verify(session.accessToken().value());
    }

    private static String withFirstCharacterChanged(String token) {
        char replacement = token.charAt(0) == 'A' ? 'B' : 'A';
        return replacement + token.substring(1);
    }

    private static AuthException assertFailure(AuthFailure expected, Executable action) {
        AuthException thrown = assertThrows(AuthException.class, action);
        assertEquals(expected, thrown.failure());
        return thrown;
    }
}
