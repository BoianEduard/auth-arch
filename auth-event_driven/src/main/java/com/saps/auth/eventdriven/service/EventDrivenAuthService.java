package com.saps.auth.eventdriven.service;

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
import com.saps.auth.eventdriven.data.User;
import com.saps.auth.eventdriven.data.UserRepository;
import com.saps.auth.support.events.AuthEvent;
import com.saps.auth.support.events.AuthEventPublisher;
import com.saps.auth.support.hashing.PasswordHasher;
import com.saps.auth.support.token.TokenService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

public final class EventDrivenAuthService implements AuthService {

    private static final Duration REFRESH_TOKEN_TTL = Duration.ofDays(30);

    private final UserRepository users;
    private final PasswordHasher hasher;
    private final TokenService tokens;
    private final AuthEventPublisher events;
    private final Clock clock;
    private final ConcurrentMap<String, RefreshSession> refreshSessions = new ConcurrentHashMap<>();
    private final Set<String> revokedAccessTokens = ConcurrentHashMap.newKeySet();

    public EventDrivenAuthService(
            UserRepository users,
            PasswordHasher hasher,
            TokenService tokens,
            AuthEventPublisher events,
            Clock clock) {
        this.users = users;
        this.hasher = hasher;
        this.tokens = tokens;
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

        User user = new User(request.username(), hasher.hash(request.password()), clock.instant());
        if (!users.saveIfAbsent(user)) {
            throw new AuthException(AuthFailure.USER_ALREADY_EXISTS, "Username taken");
        }
        events.publish(new AuthEvent.UserRegistered(user.username(), clock.instant()));
    }

    @Override
    public LoginResult login(LoginRequest request) {
        if (request == null || isBlank(request.username()) || request.password() == null) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "Credentials required");
        }

        Optional<User> found = users.findByUsername(request.username());
        boolean credentialsOk = found.isPresent()
                && hasher.verify(request.password(), found.get().passwordHash());
        if (!credentialsOk) {
            events.publish(new AuthEvent.LoginFailed(
                    request.username(), AuthFailure.INVALID_CREDENTIALS, clock.instant()));
            throw new AuthException(AuthFailure.INVALID_CREDENTIALS, "Invalid credentials");
        }

        AuthSession session = issueSession(request.username());
        events.publish(new AuthEvent.LoginSucceeded(request.username(), clock.instant()));
        return new LoginResult.Authenticated(session);
    }

    @Override
    public AuthSession refresh(RefreshToken refreshToken) {
        if (refreshToken == null || isBlank(refreshToken.value())) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "Refresh token required");
        }

        RefreshSession previous = refreshSessions.get(refreshToken.value());
        if (previous == null) {
            throw invalidRefreshToken();
        }
        if (!clock.instant().isBefore(previous.expiresAt())) {
            refreshSessions.remove(refreshToken.value(), previous);
            throw new AuthException(AuthFailure.REFRESH_TOKEN_EXPIRED, "Refresh token expired");
        }
        if (!refreshSessions.remove(refreshToken.value(), previous)) {
            throw invalidRefreshToken();
        }

        revokedAccessTokens.add(previous.accessToken());
        AuthSession refreshed = issueSession(previous.username());
        events.publish(new AuthEvent.SessionRefreshed(previous.username(), clock.instant()));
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

        RefreshSession refreshSession = refreshSessions.get(session.refreshToken().value());
        String username;
        if (refreshSession != null
                && !refreshSession.accessToken().equals(session.accessToken().value())) {
            throw invalidRefreshToken();
        }
        if (refreshSession == null) {
            if (revokedAccessTokens.contains(session.accessToken().value())) {
                return;
            }
            username = tokens.verify(session.accessToken().value()).username();
        } else {
            username = refreshSession.username();
        }
        if (refreshSession != null) {
            refreshSessions.remove(session.refreshToken().value(), refreshSession);
        }
        revokedAccessTokens.add(session.accessToken().value());
        events.publish(new AuthEvent.SessionLoggedOut(username, clock.instant()));
    }

    @Override
    public Identity verify(String token) {
        Identity identity = tokens.verify(token);
        if (revokedAccessTokens.contains(token)) {
            throw new AuthException(AuthFailure.INVALID_TOKEN, "Token revoked");
        }
        return identity;
    }

    private AuthSession issueSession(String username) {
        AuthToken accessToken = tokens.issue(username);
        Instant refreshExpiresAt = clock.instant().plus(REFRESH_TOKEN_TTL);
        RefreshToken refreshToken = new RefreshToken(UUID.randomUUID().toString(), refreshExpiresAt);
        refreshSessions.put(refreshToken.value(),
                new RefreshSession(username, accessToken.value(), refreshExpiresAt));
        return new AuthSession(accessToken, refreshToken);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static AuthException invalidRefreshToken() {
        return new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
    }

    private record RefreshSession(String username, String accessToken, Instant expiresAt) {
    }
}
