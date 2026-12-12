package com.saps.auth.godclass;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.AuthorizationService;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.Permission;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * God-class baseline: the anti-pattern that the structured variants are
 * compared with. One class validates input, keeps users, roles and sessions,
 * hashes passwords, signs tokens and checks permissions.
 *
 * <p>It has the problems named in the project plan: hard-coded algorithms, a
 * singleton with global state, one large if/else and role checks in several
 * places. Only the structure is bad on purpose. The behavior, the algorithms
 * and the stored formats are the same as in the other variants, so a measured
 * difference comes from the structure and not from different work.
 */
public final class AuthManager implements AuthService, AuthorizationService {

    private static final byte[] SECRET = "dev-secret-change-me".getBytes(StandardCharsets.UTF_8);
    private static final Duration ACCESS_TOKEN_TTL = Duration.ofMinutes(15);
    private static final Duration REFRESH_TOKEN_TTL = Duration.ofDays(30);
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private static final AuthManager INSTANCE = new AuthManager();

    private final SecureRandom random = new SecureRandom();
    private Map<String, String> passwordHashes;
    private Map<String, Set<String>> rolesByUser;
    private Map<String, RefreshSession> refreshSessions;
    private Set<String> revokedAccessTokens;
    private Clock clock;

    private AuthManager() {
        reset(Clock.systemUTC());
    }

    public static AuthManager getInstance() {
        return INSTANCE;
    }

    /**
     * Starts again with empty state and the given clock. Tests and benchmarks
     * need it because there is only one instance. Not safe while other threads
     * use the manager.
     */
    public void reset(Clock clock) {
        // new maps, because clear() would keep the tables grown by the previous run
        passwordHashes = new ConcurrentHashMap<>();
        rolesByUser = new ConcurrentHashMap<>();
        refreshSessions = new ConcurrentHashMap<>();
        revokedAccessTokens = ConcurrentHashMap.newKeySet();
        this.clock = clock;
    }

    @Override
    public void register(RegisterRequest request) {
        handle("register", request, null);
    }

    @Override
    public LoginResult login(LoginRequest request) {
        return (LoginResult) handle("login", request, null);
    }

    @Override
    public AuthSession refresh(RefreshToken refreshToken) {
        return (AuthSession) handle("refresh", refreshToken, null);
    }

    @Override
    public void logout(AuthSession session) {
        handle("logout", session, null);
    }

    @Override
    public Identity verify(String token) {
        return (Identity) handle("verify", token, null);
    }

    @Override
    public boolean isAllowed(Identity who, Permission permission) {
        return (Boolean) handle("isAllowed", who, permission);
    }

    public void assignRole(String username, String role) {
        handle("assignRole", username, role);
    }

    private Object handle(String action, Object first, Object second) {
        if (action.equals("register")) {
            RegisterRequest request = (RegisterRequest) first;
            if (request == null
                    || isBlank(request.username())
                    || request.password() == null
                    || request.password().length() < 8) {
                throw new AuthException(AuthFailure.INVALID_INPUT,
                        "Username required, password min 8 chars");
            }
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            String hash = "sha256$" + Base64.getEncoder().encodeToString(salt)
                    + "$" + Base64.getEncoder().encodeToString(sha256(salt, request.password()));
            if (passwordHashes.putIfAbsent(request.username(), hash) != null) {
                throw new AuthException(AuthFailure.USER_ALREADY_EXISTS, "Username taken");
            }
            // every new account gets the default role
            rolesByUser.computeIfAbsent(request.username(), key -> ConcurrentHashMap.newKeySet())
                    .add("USER");
            return null;

        } else if (action.equals("login")) {
            LoginRequest request = (LoginRequest) first;
            if (request == null || isBlank(request.username()) || request.password() == null) {
                throw new AuthException(AuthFailure.INVALID_INPUT, "Credentials required");
            }
            String storedHash = passwordHashes.get(request.username());
            boolean credentialsOk = false;
            if (storedHash != null) {
                String[] parts = storedHash.split("\\$");
                if (parts.length == 3 && parts[0].equals("sha256")) {
                    byte[] salt = Base64.getDecoder().decode(parts[1]);
                    byte[] expected = Base64.getDecoder().decode(parts[2]);
                    credentialsOk = MessageDigest.isEqual(expected, sha256(salt, request.password()));
                }
            }
            if (!credentialsOk) {
                // same error for "no such user" and "wrong password": no user enumeration
                throw new AuthException(AuthFailure.INVALID_CREDENTIALS, "Invalid credentials");
            }
            return new LoginResult.Authenticated(newSession(request.username()));

        } else if (action.equals("refresh")) {
            RefreshToken refreshToken = (RefreshToken) first;
            if (refreshToken == null || isBlank(refreshToken.value())) {
                throw new AuthException(AuthFailure.INVALID_INPUT, "Refresh token required");
            }
            RefreshSession previous = refreshSessions.get(refreshToken.value());
            if (previous == null) {
                throw new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
            }
            if (!clock.instant().isBefore(previous.expiresAt())) {
                refreshSessions.remove(refreshToken.value(), previous);
                throw new AuthException(AuthFailure.REFRESH_TOKEN_EXPIRED, "Refresh token expired");
            }
            // only one caller can remove it, so the token works once even under concurrency
            if (!refreshSessions.remove(refreshToken.value(), previous)) {
                throw new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
            }
            revokedAccessTokens.add(previous.accessToken());
            return newSession(previous.username());

        } else if (action.equals("logout")) {
            AuthSession session = (AuthSession) first;
            if (session == null
                    || session.accessToken() == null
                    || isBlank(session.accessToken().value())
                    || session.refreshToken() == null
                    || isBlank(session.refreshToken().value())) {
                throw new AuthException(AuthFailure.INVALID_INPUT, "Session required");
            }
            String accessToken = session.accessToken().value();
            RefreshSession stored = refreshSessions.get(session.refreshToken().value());
            if (stored != null) {
                if (!stored.accessToken().equals(accessToken)) {
                    throw new AuthException(AuthFailure.INVALID_REFRESH_TOKEN, "Invalid refresh token");
                }
                refreshSessions.remove(session.refreshToken().value(), stored);
            } else if (revokedAccessTokens.contains(accessToken)) {
                return null; // already logged out
            } else {
                readToken(accessToken); // rejects a forged or expired token
            }
            revokedAccessTokens.add(accessToken);
            return null;

        } else if (action.equals("verify")) {
            String token = (String) first;
            Identity identity = readToken(token);
            if (revokedAccessTokens.contains(token)) {
                throw new AuthException(AuthFailure.INVALID_TOKEN, "Token revoked");
            }
            return identity;

        } else if (action.equals("isAllowed")) {
            Identity who = (Identity) first;
            Permission permission = (Permission) second;
            if (who == null || permission == null) {
                return false; // deny by default
            }
            Set<String> roles = rolesByUser.getOrDefault(who.username(), Set.of());
            if (permission.name().equals("profile:read")) {
                return roles.contains("USER") || roles.contains("ADMIN");
            } else if (permission.name().equals("users:manage")) {
                return roles.contains("ADMIN");
            } else {
                return false;
            }

        } else if (action.equals("assignRole")) {
            String username = (String) first;
            String role = (String) second;
            if (!"USER".equals(role) && !"ADMIN".equals(role)) {
                throw new AuthException(AuthFailure.INVALID_INPUT, "Unknown role: " + role);
            }
            rolesByUser.computeIfAbsent(username, key -> ConcurrentHashMap.newKeySet()).add(role);
            return null;

        } else {
            throw new IllegalArgumentException("Unknown action: " + action);
        }
    }

    private AuthSession newSession(String username) {
        Instant accessExpiresAt = clock.instant().plus(ACCESS_TOKEN_TTL);
        String payload = "v2|" + base64Url(username.getBytes(StandardCharsets.UTF_8))
                + "|" + accessExpiresAt.getEpochSecond()
                + "|" + UUID.randomUUID();
        String body = base64Url(payload.getBytes(StandardCharsets.UTF_8));
        AuthToken accessToken = new AuthToken(body + "." + base64Url(hmacSha256(body)), accessExpiresAt);

        Instant refreshExpiresAt = clock.instant().plus(REFRESH_TOKEN_TTL);
        RefreshToken refreshToken = new RefreshToken(UUID.randomUUID().toString(), refreshExpiresAt);
        refreshSessions.put(refreshToken.value(),
                new RefreshSession(username, accessToken.value(), refreshExpiresAt));
        return new AuthSession(accessToken, refreshToken);
    }

    private Identity readToken(String token) {
        int dot = token == null ? -1 : token.indexOf('.');
        if (dot < 0) {
            throw new AuthException(AuthFailure.INVALID_TOKEN, "Invalid token");
        }
        String username;
        Instant expiresAt;
        try {
            String body = token.substring(0, dot);
            byte[] signature = Base64.getUrlDecoder().decode(token.substring(dot + 1));
            if (!MessageDigest.isEqual(signature, hmacSha256(body))) {
                throw new AuthException(AuthFailure.INVALID_TOKEN, "Invalid token");
            }
            String payload = new String(Base64.getUrlDecoder().decode(body), StandardCharsets.UTF_8);
            String[] parts = payload.split("\\|", -1);
            if (!payload.startsWith("v2|") || parts.length != 4) {
                throw new AuthException(AuthFailure.INVALID_TOKEN, "Invalid token");
            }
            username = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            expiresAt = Instant.ofEpochSecond(Long.parseLong(parts[2]));
            UUID.fromString(parts[3]);
        } catch (IllegalArgumentException e) {
            // not valid base64url, or a malformed payload
            throw new AuthException(AuthFailure.INVALID_TOKEN, "Invalid token");
        }
        if (!clock.instant().isBefore(expiresAt)) {
            throw new AuthException(AuthFailure.TOKEN_EXPIRED, "Token expired");
        }
        return new Identity(username, expiresAt);
    }

    private static byte[] sha256(byte[] salt, String password) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(salt);
            return sha.digest(password.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] hmacSha256(String body) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(SECRET, "HmacSHA256"));
            return mac.doFinal(body.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base64Url(byte[] bytes) {
        return URL_ENCODER.encodeToString(bytes);
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record RefreshSession(String username, String accessToken, Instant expiresAt) {
    }
}
