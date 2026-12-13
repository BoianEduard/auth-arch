package com.saps.auth.eventdriven;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthorizationService;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.Permission;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.support.events.AuthEvent;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.rbac.DefaultRoleAssigner;
import com.saps.auth.support.rbac.InMemoryRoleAssignmentRepository;
import com.saps.auth.support.rbac.InMemoryRoleRepository;
import com.saps.auth.support.rbac.RbacAuthorizationService;
import com.saps.auth.support.rbac.Role;
import com.saps.auth.support.token.HmacTokenService;
import com.saps.auth.eventdriven.data.InMemoryUserRepository;
import com.saps.auth.eventdriven.service.EventDrivenAuthService;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CopyOnWriteArrayList;

public final class Demo {

    private Demo() {
    }

    public static void main(String[] args) {
        Clock clock = Clock.systemUTC();
        InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
        InMemoryRoleRepository roles = new InMemoryRoleRepository();
        Permission profileRead = Permission.of("profile:read");
        roles.save(new Role("USER", Set.of(profileRead)));

        AuthorizationService authorization =
                new RbacAuthorizationService(roles, assignments);
        SimpleEventBus eventBus = new SimpleEventBus();
        eventBus.subscribe(new DefaultRoleAssigner(assignments, "USER"));
        List<AuthEvent> observedEvents = new CopyOnWriteArrayList<>();
        AtomicReference<String> deliveredCode = new AtomicReference<>();
        eventBus.subscribe(observedEvents::add);

        MfaCapableAuthService auth = new EventDrivenAuthService(
                new InMemoryUserRepository(),
                new Sha256SaltedHasher(),
                new HmacTokenService(
                        "dev-secret-change-me".getBytes(StandardCharsets.UTF_8),
                        Duration.ofMinutes(15),
                        clock),
                eventBus,
                (username, code) -> deliveredCode.set(code),
                clock);

        auth.register(new RegisterRequest("alice", "correct-horse"));
        require(assignments.rolesOf("alice").contains("USER"),
                "UserRegistered should trigger default role assignment");
        require(isSixDigitCode(deliveredCode.get()),
                "Registration should deliver a six-digit MFA code");

        LoginResult result = auth.login(
                new LoginRequest("alice", "correct-horse", null));
        require(result instanceof LoginResult.MfaRequired,
                "Successful password verification should require MFA");
        LoginResult.MfaRequired challenge = (LoginResult.MfaRequired) result;
        String originalCode = deliveredCode.get();
        expectFailure(AuthFailure.MFA_INVALID_CODE,
                () -> auth.completeMfa(new MfaVerifyRequest(
                        challenge.challengeToken(), differentCode(originalCode))));

        LoginResult.MfaRequired resentChallenge =
                auth.resendMfa(challenge.challengeToken());
        require(resentChallenge.challengeToken().equals(challenge.challengeToken()),
                "Resending should retain the challenge token");
        require(isSixDigitCode(deliveredCode.get()),
                "Resending should deliver a six-digit MFA code");
        AuthSession session = auth.completeMfa(new MfaVerifyRequest(
                resentChallenge.challengeToken(), deliveredCode.get()));

        Identity identity = auth.verify(session.accessToken().value());
        require(authorization.isAllowed(identity, profileRead),
                "The event-assigned USER role should grant profile:read");

        expectFailure(AuthFailure.INVALID_CREDENTIALS,
                () -> auth.login(new LoginRequest("alice", "wrong-password", null)));

        AuthSession refreshed = auth.refresh(session.refreshToken());
        expectFailure(AuthFailure.INVALID_TOKEN,
                () -> auth.verify(session.accessToken().value()));
        expectFailure(AuthFailure.INVALID_REFRESH_TOKEN,
                () -> auth.refresh(session.refreshToken()));

        auth.logout(refreshed);
        expectFailure(AuthFailure.INVALID_TOKEN,
                () -> auth.verify(refreshed.accessToken().value()));

        require(observedEvents.stream().anyMatch(AuthEvent.LoginFailed.class::isInstance),
                "Failed login should publish LoginFailed");
        require(observedEvents.stream().anyMatch(AuthEvent.MfaChallengeIssued.class::isInstance),
                "Issuing a challenge should publish MfaChallengeIssued");
        require(observedEvents.stream().anyMatch(AuthEvent.MfaCodeResent.class::isInstance),
                "Resending a code should publish MfaCodeResent");
        System.out.println("Event-driven auth demo passed.");
        observedEvents.forEach(event -> System.out.println("  " + event));
    }

    private static boolean isSixDigitCode(String code) {
        return code != null && code.matches("[0-9]{6}");
    }

    private static String differentCode(String code) {
        char replacement = code.charAt(0) == '0' ? '1' : '0';
        return replacement + code.substring(1);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private static void expectFailure(AuthFailure expected, Runnable operation) {
        try {
            operation.run();
        } catch (AuthException exception) {
            if (exception.failure() == expected) {
                return;
            }
            throw new IllegalStateException(
                    "Expected " + expected + " but got " + exception.failure(), exception);
        }
        throw new IllegalStateException("Expected authentication failure: " + expected);
    }
}
