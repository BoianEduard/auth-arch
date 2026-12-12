package com.saps.auth.godclass;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.Permission;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * There is no way to replace the hashing, the tokens or the storage, so every
 * test goes through the whole class. The manager is a singleton: without the
 * reset in setUp, users and sessions would leak from one test into the next.
 */
class AuthManagerTest {

    private static final String PASSWORD = "correct-horse";
    private static final Permission PROFILE_READ = Permission.of("profile:read");
    private static final Permission USERS_MANAGE = Permission.of("users:manage");

    private final AuthManager auth = AuthManager.getInstance();
    private final Map<String, String> mfaCodes = new HashMap<>();
    private Instant now;

    @BeforeEach
    void setUp() {
        now = Instant.parse("2026-01-01T00:00:00Z");
        auth.reset(new Clock() {
            @Override
            public Instant instant() {
                return now;
            }

            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }
        }, mfaCodes::put);
    }

    // ---- global state ----

    @Test
    void everyCallerSharesTheSameInstanceAndState() {
        auth.register(new RegisterRequest("alice", PASSWORD));

        AuthManager other = AuthManager.getInstance();

        assertSame(auth, other);
        assertFailure(AuthFailure.USER_ALREADY_EXISTS,
                () -> other.register(new RegisterRequest("alice", PASSWORD)));
    }

    @Test
    void resetRemovesUsersRolesAndSessions() {
        AuthSession session = registerAndLogin("alice");
        auth.assignRole("alice", "ADMIN");
        Identity alice = auth.verify(session.accessToken().value());

        auth.reset(Clock.fixed(now, ZoneOffset.UTC), mfaCodes::put);

        assertFalse(auth.isAllowed(alice, PROFILE_READ));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(session.refreshToken()));
        assertDoesNotThrow(() -> auth.register(new RegisterRequest("alice", PASSWORD)));
    }

    // ---- register and login ----

    @Test
    void registerRejectsInvalidInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.register(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.register(new RegisterRequest(" ", PASSWORD)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.register(new RegisterRequest("alice", null)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.register(new RegisterRequest("alice", "short12")));
    }

    @Test
    void registerRejectsADuplicateAndKeepsTheFirstPassword() {
        auth.register(new RegisterRequest("alice", PASSWORD));

        assertFailure(AuthFailure.USER_ALREADY_EXISTS,
                () -> auth.register(new RegisterRequest("alice", "another-password")));

        assertDoesNotThrow(() -> login("alice"));
    }

    @Test
    void loginRejectsMissingInput() {
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.login(null));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.login(new LoginRequest("", PASSWORD, RequestContext.unknown())));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.login(new LoginRequest("alice", null, RequestContext.unknown())));
    }

    @Test
    void wrongPasswordAndUnknownUserGetTheSameError() {
        auth.register(new RegisterRequest("alice", PASSWORD));

        AuthException wrongPassword = assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> auth.login(new LoginRequest("alice", "wrong-password", RequestContext.unknown())));
        AuthException unknownUser = assertFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> auth.login(new LoginRequest("nobody", PASSWORD, RequestContext.unknown())));

        assertEquals(wrongPassword.getMessage(), unknownUser.getMessage());
    }

    // ---- access tokens ----

    @Test
    void verifyReturnsTheIdentityUntilTheTokenExpires() {
        AuthToken token = registerAndLogin("alice").accessToken();

        assertEquals(new Identity("alice", token.expiresAt()), auth.verify(token.value()));

        now = token.expiresAt().minusSeconds(1);
        assertDoesNotThrow(() -> auth.verify(token.value()));

        now = token.expiresAt();
        assertFailure(AuthFailure.TOKEN_EXPIRED, () -> auth.verify(token.value()));
    }

    @Test
    void verifyRejectsTokensItDidNotIssue() {
        String token = registerAndLogin("alice").accessToken().value();
        String signature = token.substring(token.indexOf('.'));

        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(null));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(""));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify("not-a-token"));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify("%%%.%%%"));
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify("dGFtcGVyZWQ" + signature));
    }

    // ---- refresh and logout ----

    @Test
    void refreshRotatesBothTokens() {
        AuthSession first = registerAndLogin("alice");

        AuthSession second = auth.refresh(first.refreshToken());

        assertNotEquals(first.accessToken().value(), second.accessToken().value());
        assertNotEquals(first.refreshToken().value(), second.refreshToken().value());
        assertEquals("alice", auth.verify(second.accessToken().value()).username());
        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(first.accessToken().value()));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(first.refreshToken()));
    }

    @Test
    void refreshRejectsMissingUnknownAndExpiredTokens() {
        AuthSession session = registerAndLogin("alice");
        Instant expiresAt = session.refreshToken().expiresAt();

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.refresh(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.refresh(new RefreshToken(" ", expiresAt)));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN,
                () -> auth.refresh(new RefreshToken("unknown", expiresAt)));

        now = now.plus(Duration.ofDays(30));
        assertFailure(AuthFailure.REFRESH_TOKEN_EXPIRED, () -> auth.refresh(session.refreshToken()));
    }

    @Test
    void logoutInvalidatesBothTokensAndCanBeRepeated() {
        AuthSession session = registerAndLogin("alice");

        auth.logout(session);

        assertFailure(AuthFailure.INVALID_TOKEN, () -> auth.verify(session.accessToken().value()));
        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN, () -> auth.refresh(session.refreshToken()));
        assertDoesNotThrow(() -> auth.logout(session));
    }

    @Test
    void logoutRejectsTokensFromTwoDifferentSessions() {
        AuthSession first = registerAndLogin("alice");
        AuthSession second = login("alice");

        assertFailure(AuthFailure.INVALID_REFRESH_TOKEN,
                () -> auth.logout(new AuthSession(first.accessToken(), second.refreshToken())));

        assertDoesNotThrow(() -> auth.verify(first.accessToken().value()));
        assertDoesNotThrow(() -> auth.verify(second.accessToken().value()));
    }

    @Test
    void logoutRejectsAnIncompleteSession() {
        AuthSession session = registerAndLogin("alice");

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.logout(null));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.logout(new AuthSession(null, session.refreshToken())));
        assertFailure(AuthFailure.INVALID_INPUT,
                () -> auth.logout(new AuthSession(session.accessToken(), null)));
    }

    // ---- roles ----

    @Test
    void aNewUserCanReadTheProfileButNotManageUsers() {
        Identity alice = auth.verify(registerAndLogin("alice").accessToken().value());

        assertTrue(auth.isAllowed(alice, PROFILE_READ));
        assertFalse(auth.isAllowed(alice, USERS_MANAGE));
        assertFailure(AuthFailure.FORBIDDEN, () -> auth.require(alice, USERS_MANAGE));
    }

    @Test
    void anAdminCanAlsoManageUsers() {
        Identity alice = auth.verify(registerAndLogin("alice").accessToken().value());

        auth.assignRole("alice", "ADMIN");

        assertTrue(auth.isAllowed(alice, PROFILE_READ));
        assertTrue(auth.isAllowed(alice, USERS_MANAGE));
    }

    @Test
    void everythingElseIsDenied() {
        Identity alice = auth.verify(registerAndLogin("alice").accessToken().value());
        Identity stranger = new Identity("stranger", now);

        assertFalse(auth.isAllowed(null, PROFILE_READ));
        assertFalse(auth.isAllowed(alice, null));
        assertFalse(auth.isAllowed(stranger, PROFILE_READ));
        assertFalse(auth.isAllowed(alice, Permission.of("reports:read")));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.assignRole("alice", "AUDITOR"));
    }

    // ---- helpers ----

    private AuthSession registerAndLogin(String username) {
        auth.register(new RegisterRequest(username, PASSWORD));
        return login(username);
    }

    private AuthSession login(String username) {
        LoginResult result = auth.login(new LoginRequest(username, PASSWORD, RequestContext.unknown()));
        String challenge = assertInstanceOf(LoginResult.MfaRequired.class, result).challengeToken();
        return auth.completeMfa(new MfaVerifyRequest(challenge, mfaCodes.get(username)));
    }

    private static AuthException assertFailure(AuthFailure expected, Executable action) {
        AuthException thrown = assertThrows(AuthException.class, action);
        assertEquals(expected, thrown.failure());
        return thrown;
    }
}
