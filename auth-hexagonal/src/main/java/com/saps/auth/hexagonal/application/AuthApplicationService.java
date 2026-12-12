package com.saps.auth.hexagonal.application;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.hexagonal.application.domain.MfaChallenge;
import com.saps.auth.hexagonal.application.domain.RefreshSession;
import com.saps.auth.hexagonal.application.domain.User;
import com.saps.auth.hexagonal.application.port.out.EventSink;
import com.saps.auth.hexagonal.application.port.out.MfaChallengeStore;
import com.saps.auth.hexagonal.application.port.out.MfaCodeSender;
import com.saps.auth.hexagonal.application.port.out.PasswordHashing;
import com.saps.auth.hexagonal.application.port.out.SessionStore;
import com.saps.auth.hexagonal.application.port.out.TokenIssuer;
import com.saps.auth.hexagonal.application.port.out.UserStore;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Application core of the hexagonal variant. It implements the inbound port
 * ({@link MfaCapableAuthService}, defined in auth-api) and talks to the outside world
 * only through the outbound ports in {@code application.port.out}.
 * It imports nothing from auth-support or from any adapter.
 */
public final class AuthApplicationService implements MfaCapableAuthService {

    private static final SecureRandom MFA_RANDOM = new SecureRandom();
    private static final Duration MFA_CHALLENGE_TTL = Duration.ofSeconds(15);
    private static final Duration REFRESH_TOKEN_TTL = Duration.ofDays(30);

    private final UserStore users;
    private final PasswordHashing hashing;
    private final TokenIssuer tokens;
    private final SessionStore sessions;
    private final MfaChallengeStore challenges;
    private final MfaCodeSender codeSender;
    private final EventSink events;
    private final Clock clock;

    public AuthApplicationService(UserStore users,
                                  PasswordHashing hashing,
                                  TokenIssuer tokens,
                                  SessionStore sessions,
                                  MfaChallengeStore challenges,
                                  MfaCodeSender codeSender,
                                  EventSink events,
                                  Clock clock) {
        this.users = users;
        this.hashing = hashing;
        this.tokens = tokens;
        this.sessions = sessions;
        this.challenges = challenges;
        this.codeSender = codeSender;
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
        LoginResult.MfaRequired registrationChallenge = issueMfaChallenge(user.username());
        challenges.rememberRegistrationChallenge(user.username(), registrationChallenge.challengeToken());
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

        // a code sent when the user registered is reused if it has not expired yet
        Optional<String> registrationToken = challenges.takeRegistrationChallenge(request.username());
        if (registrationToken.isPresent()) {
            Optional<MfaChallenge> pending = challenges.find(registrationToken.get());
            if (pending.isPresent() && clock.instant().isBefore(pending.get().expiresAt())) {
                return new LoginResult.MfaRequired(registrationToken.get(), pending.get().expiresAt());
            }
            pending.ifPresent(expired -> challenges.remove(registrationToken.get(), expired));
        }
        return issueMfaChallenge(request.username());
    }

    @Override
    public AuthSession completeMfa(MfaVerifyRequest request) {
        if (request == null || isBlank(request.challengeToken()) || isBlank(request.code())) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "MFA challenge and code required");
        }

        MfaChallenge challenge = challenges.find(request.challengeToken())
                .orElseThrow(AuthApplicationService::invalidMfaCode);
        if (!clock.instant().isBefore(challenge.expiresAt())) {
            events.loginFailed(challenge.username(), AuthFailure.MFA_CHALLENGE_EXPIRED, clock.instant());
            throw new AuthException(AuthFailure.MFA_CHALLENGE_EXPIRED, "MFA challenge expired");
        }
        if (!MessageDigest.isEqual(
                challenge.code().getBytes(StandardCharsets.UTF_8),
                request.code().getBytes(StandardCharsets.UTF_8))) {
            events.loginFailed(challenge.username(), AuthFailure.MFA_INVALID_CODE, clock.instant());
            throw invalidMfaCode();
        }
        if (!challenges.remove(request.challengeToken(), challenge)) {
            throw invalidMfaCode();
        }

        events.loginSucceeded(challenge.username(), clock.instant());
        return issueSession(challenge.username());
    }

    @Override
    public LoginResult.MfaRequired resendMfa(String challengeToken) {
        if (isBlank(challengeToken)) {
            throw new AuthException(AuthFailure.INVALID_INPUT, "MFA challenge required");
        }

        MfaChallenge previous = challenges.find(challengeToken)
                .orElseThrow(AuthApplicationService::invalidMfaCode);
        Instant expiresAt = clock.instant().plus(MFA_CHALLENGE_TTL);
        MfaChallenge renewed = new MfaChallenge(previous.username(), generateMfaCode(), expiresAt);
        if (!challenges.replace(challengeToken, previous, renewed)) {
            throw invalidMfaCode();
        }

        events.mfaCodeResent(previous.username(), clock.instant());
        codeSender.send(previous.username(), renewed.code());
        return new LoginResult.MfaRequired(challengeToken, expiresAt);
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

    private LoginResult.MfaRequired issueMfaChallenge(String username) {
        Instant expiresAt = clock.instant().plus(MFA_CHALLENGE_TTL);
        String challengeToken = UUID.randomUUID().toString();
        String code = generateMfaCode();
        challenges.save(challengeToken, new MfaChallenge(username, code, expiresAt));
        events.mfaChallengeIssued(username, clock.instant());
        codeSender.send(username, code);
        return new LoginResult.MfaRequired(challengeToken, expiresAt);
    }

    private static String generateMfaCode() {
        return String.format(Locale.ROOT, "%06d", MFA_RANDOM.nextInt(1_000_000));
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static AuthException invalidMfaCode() {
        return new AuthException(AuthFailure.MFA_INVALID_CODE, "Invalid or expired MFA challenge");
    }

    private static AuthException invalidRefreshToken() {
        return new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
    }
}
