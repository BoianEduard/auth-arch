package com.saps.auth.hexagonal.application;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.hexagonal.application.domain.RefreshSession;
import com.saps.auth.hexagonal.application.domain.User;
import com.saps.auth.hexagonal.application.port.out.EventSink;
import com.saps.auth.hexagonal.application.port.out.PasswordHashing;
import com.saps.auth.hexagonal.application.port.out.SessionStore;
import com.saps.auth.hexagonal.application.port.out.TokenIssuer;
import com.saps.auth.hexagonal.application.port.out.UserStore;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Application core of the hexagonal variant. It implements the inbound port
 * ({@link AuthService}, defined in auth-api) and talks to the outside world
 * only through the outbound ports in {@code application.port.out}.
 * It imports nothing from auth-support or from any adapter.
 */
public final class AuthApplicationService implements AuthService {

    private static final Duration REFRESH_TOKEN_TTL = Duration.ofDays(30);

    private final UserStore users;
    private final PasswordHashing hashing;
    private final TokenIssuer tokens;
    private final SessionStore sessions;
    private final EventSink events;
    private final Clock clock;

    public AuthApplicationService(UserStore users,
                                  PasswordHashing hashing,
                                  TokenIssuer tokens,
                                  SessionStore sessions,
                                  EventSink events,
                                  Clock clock) {
        this.users = users;
        this.hashing = hashing;
        this.tokens = tokens;
        this.sessions = sessions;
        this.events = events;
        this.clock = clock;
    }

    @Override
    public void register(RegisterRequest request) {
        if (request == null
                || isBlank(request.username())
                || request.password() == null
                || request.password().length() < 8) {
            throw new AuthException(AuthFailure.INVALID_INPUT,
                    "Username required, password min 8 chars");
        }

        User user = new User(request.username(),
                hashing.hash(request.password()),
                clock.instant());

        if (!users.saveIfAbsent(user)) {
            throw new AuthException(AuthFailure.USER_ALREADY_EXISTS, "Username taken");
        }
        events.userRegistered(user.username(), clock.instant());
    }

    @Override
    public LoginResult login(LoginRequest request) {
        if (request == null || isBlank(request.username()) || request.password() == null) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "Credentials required");
        }

        Optional<User> found = users.findByUsername(request.username());
        boolean credentialsOk = found.isPresent()
                && hashing.verify(request.password(), found.get().passwordHash());

        if (!credentialsOk) {
            events.loginFailed(request.username(), AuthFailure.INVALID_CREDENTIALS, clock.instant());
            // same error for "no such user" and "wrong password": no user enumeration
            throw new AuthException(AuthFailure.INVALID_CREDENTIALS, "Invalid credentials");
        }

        events.loginSucceeded(request.username(), clock.instant());
        return new LoginResult.Authenticated(issueSession(request.username()));
    }

    @Override
    public AuthSession refresh(RefreshToken refreshToken) {
        if (refreshToken == null || isBlank(refreshToken.value())) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "Refresh token required");
        }

        RefreshSession previous = sessions.find(refreshToken.value())
                .orElseThrow(AuthApplicationService::invalidRefreshToken);
        if (!clock.instant().isBefore(previous.expiresAt())) {
            sessions.remove(refreshToken.value(), previous);
            throw new AuthException(AuthFailure.REFRESH_TOKEN_EXPIRED, "Refresh token expired");
        }
        if (!sessions.remove(refreshToken.value(), previous)) {
            throw invalidRefreshToken();
        }

        sessions.revokeAccessToken(previous.accessToken());
        AuthSession refreshed = issueSession(previous.username());
        events.sessionRefreshed(previous.username(), clock.instant());
        return refreshed;
    }

    @Override
    public void logout(AuthSession session) {
        if (session == null
                || session.accessToken() == null
                || isBlank(session.accessToken().value())
                || session.refreshToken() == null
                || isBlank(session.refreshToken().value())) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "Session required");
        }

        String refreshValue = session.refreshToken().value();
        String accessValue = session.accessToken().value();

        Optional<RefreshSession> stored = sessions.find(refreshValue);
        if (stored.isPresent() && !stored.get().accessToken().equals(accessValue)) {
            throw invalidRefreshToken();
        }

        String username;
        if (stored.isEmpty()) {
            if (sessions.isRevoked(accessValue)) {
                return; // already logged out: idempotent
            }
            username = tokens.verify(accessValue).username();
        } else {
            username = stored.get().username();
            sessions.remove(refreshValue, stored.get());
        }
        sessions.revokeAccessToken(accessValue);
        events.sessionLoggedOut(username, clock.instant());
    }

    @Override
    public Identity verify(String token) {
        Identity identity = tokens.verify(token);
        if (sessions.isRevoked(token)) {
            throw new AuthException(AuthFailure.INVALID_TOKEN, "Token revoked");
        }
        return identity;
    }

    private AuthSession issueSession(String username) {
        AuthToken accessToken = tokens.issue(username);
        Instant refreshExpiresAt = clock.instant().plus(REFRESH_TOKEN_TTL);
        RefreshToken refreshToken = new RefreshToken(UUID.randomUUID().toString(), refreshExpiresAt);
        sessions.save(refreshToken.value(),
                new RefreshSession(username, accessToken.value(), refreshExpiresAt));
        return new AuthSession(accessToken, refreshToken);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static AuthException invalidRefreshToken() {
        return new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
    }
}
