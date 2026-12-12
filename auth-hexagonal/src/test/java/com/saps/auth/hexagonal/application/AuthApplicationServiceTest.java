package com.saps.auth.hexagonal.application;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.MutableClock;
import com.saps.auth.hexagonal.testsupport.FakeHashing;
import com.saps.auth.hexagonal.testsupport.FakeMfaChallengeStore;
import com.saps.auth.hexagonal.testsupport.FakeSessionStore;
import com.saps.auth.hexagonal.testsupport.FakeTokenIssuer;
import com.saps.auth.hexagonal.testsupport.FakeUserStore;
import com.saps.auth.hexagonal.testsupport.RecordingEventSink;
import com.saps.auth.hexagonal.testsupport.RecordingMfaCodeSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the application core in isolation: every outbound port is replaced by
 * a small fake, so no adapter, hashing algorithm or token format is involved.
 */
class AuthApplicationServiceTest {

    private static final String PASSWORD = "correct-horse";
    private static final RequestContext CTX = new RequestContext("127.0.0.1");

    private MutableClock clock;
    private FakeUserStore users;
    private RecordingEventSink events;
    private RecordingMfaCodeSender codes;
    private AuthApplicationService service;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        users = new FakeUserStore();
        events = new RecordingEventSink();
        codes = new RecordingMfaCodeSender();
        service = new AuthApplicationService(
                users,
                new FakeHashing(),
                new FakeTokenIssuer(clock),
                new FakeSessionStore(),
                new FakeMfaChallengeStore(),
                codes,
                events,
                clock);
    }

    // ---- register ----

    @Test
    void registerStoresHashedPasswordAndReportsEvent() {
        service.register(new RegisterRequest("alice", PASSWORD));

        String storedHash = users.findByUsername("alice").orElseThrow().passwordHash();
        assertNotEquals(PASSWORD, storedHash);
        assertEquals(List.of("userRegistered:alice", "mfaChallengeIssued:alice"), events.events());
    }

    @Test
    void registerRejectsInvalidInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.register(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.register(new RegisterRequest(" ", PASSWORD)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.register(new RegisterRequest("alice", null)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.register(new RegisterRequest("alice", "short12")));

        assertTrue(users.findByUsername("alice").isEmpty());
        assertTrue(events.events().isEmpty());
    }

    @Test
    void registerRejectsDuplicateUsername() {
        service.register(new RegisterRequest("alice", PASSWORD));

        assertFailure(AuthFailure.USER_ALREADY_EXISTS,
                () -> service.register(new RegisterRequest("alice", "another-password")));
        assertEquals(List.of("userRegistered:alice", "mfaChallengeIssued:alice"), events.events());
    }

    // ---- login ----

    @Test
    void loginWithValidCredentialsAsksForTheSecondFactor() {
        service.register(new RegisterRequest("alice", PASSWORD));

        LoginResult result = service.login(new LoginRequest("alice", PASSWORD, CTX));

        assertInstanceOf(LoginResult.MfaRequired.class, result);
        assertEquals(List.of("userRegistered:alice", "mfaChallengeIssued:alice"), events.events());
    }

    @Test
    void completingTheChallengeOpensASessionAndReportsTheLogin() {
        AuthSession session = registerAndLogin("alice");

        assertFalse(session.accessToken().value().isBlank());
        assertFalse(session.refreshToken().value().isBlank());
        assertEquals("loginSucceeded:alice", lastEvent());
    }

    @Test
    void loginWithWrongPasswordFailsAndReportsFailure() {
        service.register(new RegisterRequest("alice", PASSWORD));

        assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> service.login(new LoginRequest("alice", "wrong-password", CTX)));
        assertEquals("loginFailed:alice:INVALID_CREDENTIALS", lastEvent());
    }

    @Test
    void loginWithUnknownUserFailsWithTheSameError() {
        assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> service.login(new LoginRequest("nobody", PASSWORD, CTX)));
        assertEquals("loginFailed:nobody:INVALID_CREDENTIALS", lastEvent());
    }

    @Test
    void loginRejectsMissingInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.login(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.login(new LoginRequest("", PASSWORD, CTX)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.login(new LoginRequest("alice", null, CTX)));
    }

    // ---- verify ----

    @Test
    void verifyReturnsTheIdentityOfAValidToken() {
        AuthSession session = registerAndLogin("alice");

        Identity identity = service.verify(session.accessToken().value());

        assertEquals("alice", identity.username());
    }

    @Test
    void verifyRejectsAnUnknownToken() {
        assertFailure(AuthFailure.INVALID_TOKEN, () -> service.verify("not-a-token"));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> service.verify(null));
    }

    @Test
    void verifyRejectsAnExpiredToken() {
        AuthSession session = registerAndLogin("alice");

        clock.advance(Duration.ofMinutes(16));

        assertFailure(AuthFailure.TOKEN_EXPIRED, () -> service.verify(session.accessToken().value()));
    }

    // ---- refresh ----

    @Test
    void refreshIssuesANewSessionAndRevokesTheOldAccessToken() {
        AuthSession first = registerAndLogin("alice");

        AuthSession second = service.refresh(first.refreshToken());

        assertNotEquals(first.accessToken().value(), second.accessToken().value());
        assertNotEquals(first.refreshToken().value(), second.refreshToken().value());
        assertEquals("alice", service.verify(second.accessToken().value()).username());
        assertFailure(AuthFailure.INVALID_TOKEN, () -> service.verify(first.accessToken().value()));
        assertEquals("sessionRefreshed:alice", lastEvent());
    }

    @Test
    void refreshTokenCanBeUsedOnlyOnce() {
        AuthSession first = registerAndLogin("alice");
        service.refresh(first.refreshToken());

        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> service.refresh(first.refreshToken()));
    }

    @Test
    void refreshWithAnExpiredTokenFailsAndTheTokenIsGone() {
        AuthSession session = registerAndLogin("alice");

        clock.advance(Duration.ofDays(30).plusSeconds(1));

        assertFailure(AuthFailure.REFRESH_TOKEN_EXPIRED, () -> service.refresh(session.refreshToken()));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> service.refresh(session.refreshToken()));
    }

    @Test
    void refreshRejectsUnknownAndMissingTokens() {
        Instant later = clock.instant().plus(Duration.ofDays(1));

        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN,
                () -> service.refresh(new RefreshToken("unknown", later)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.refresh(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.refresh(new RefreshToken(" ", later)));
    }

    // ---- logout ----

    @Test
    void logoutInvalidatesBothCredentials() {
        AuthSession session = registerAndLogin("alice");

        service.logout(session);

        assertFailure(AuthFailure.INVALID_TOKEN, () -> service.verify(session.accessToken().value()));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> service.refresh(session.refreshToken()));
        assertEquals("sessionLoggedOut:alice", lastEvent());
    }

    @Test
    void logoutIsIdempotent() {
        AuthSession session = registerAndLogin("alice");
        service.logout(session);

        assertDoesNotThrow(() -> service.logout(session));

        long loggedOut = events.events().stream()
                .filter(e -> e.startsWith("sessionLoggedOut"))
                .count();
        assertEquals(1L, loggedOut);
    }

    @Test
    void logoutRejectsARefreshTokenThatBelongsToAnotherSession() {
        AuthSession first = registerAndLogin("alice");
        AuthSession second = login("alice");

        AuthSession mismatched = new AuthSession(first.accessToken(), second.refreshToken());

        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> service.logout(mismatched));
        // neither session was touched
        assertEquals("alice", service.verify(first.accessToken().value()).username());
        assertEquals("alice", service.verify(second.accessToken().value()).username());
    }

    @Test
    void logoutRejectsAnIncompleteSession() {
        AuthSession session = registerAndLogin("alice");
        AuthToken access = session.accessToken();
        RefreshToken refresh = session.refreshToken();

        assertFailure(AuthFailure.INVALID_INPUT, () -> service.logout(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.logout(new AuthSession(null, refresh)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.logout(new AuthSession(access, null)));
    }

    // ---- helpers ----

    private AuthSession registerAndLogin(String username) {
        service.register(new RegisterRequest(username, PASSWORD));
        return login(username);
    }

    private AuthSession login(String username) {
        LoginResult result = service.login(new LoginRequest(username, PASSWORD, CTX));
        LoginResult.MfaRequired challenge = assertInstanceOf(LoginResult.MfaRequired.class, result);
        return service.completeMfa(new MfaVerifyRequest(challenge.challengeToken(), codes.lastCode(username)));
    }

    private String lastEvent() {
        List<String> all = events.events();
        return all.get(all.size() - 1);
    }

    private static void assertFailure(AuthFailure expected, Executable action) {
        AuthException thrown = assertThrows(AuthException.class, action);
        assertEquals(expected, thrown.failure());
    }
}
