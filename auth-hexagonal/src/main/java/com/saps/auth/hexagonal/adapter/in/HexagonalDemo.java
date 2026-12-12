package com.saps.auth.hexagonal.adapter.in;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.AuthorizationService;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.Permission;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.hexagonal.HexagonalAuthFactory;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.rbac.DefaultRoleAssigner;
import com.saps.auth.support.rbac.InMemoryRoleAssignmentRepository;
import com.saps.auth.support.rbac.InMemoryRoleRepository;
import com.saps.auth.support.rbac.RbacAuthorizationService;
import com.saps.auth.support.rbac.Role;

import java.time.Clock;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Driving adapter: a scripted console demo of the hexagonal variant,
 * including the second factor (change request CR2).
 */
public final class HexagonalDemo {

    private HexagonalDemo() {
    }

    public static void main(String[] args) {
        Permission profileRead = Permission.of("profile:read");
        Permission usersManage = Permission.of("users:manage");

        InMemoryRoleRepository roles = new InMemoryRoleRepository();
        roles.save(new Role("USER", Set.of(profileRead)));
        roles.save(new Role("ADMIN", Set.of(profileRead, usersManage)));
        InMemoryRoleAssignmentRepository assignments = new InMemoryRoleAssignmentRepository();
        AuthorizationService authz = new RbacAuthorizationService(roles, assignments);

        SimpleEventBus bus = new SimpleEventBus();
        bus.subscribe(new DefaultRoleAssigner(assignments, "USER"));
        bus.subscribe(event -> System.out.println("  [event] " + event));

        Map<String, String> codes = new ConcurrentHashMap<>();
        MfaCapableAuthService auth = HexagonalAuthFactory.create(Clock.systemUTC(), bus, (user, code) -> {
            codes.put(user, code);
            System.out.println("  [mfa code for " + user + "] " + code);
        });
        RequestContext ctx = new RequestContext("127.0.0.1");

        auth.register(new RegisterRequest("alice", "correct-horse"));
        assignments.assign("alice", "ADMIN");
        auth.register(new RegisterRequest("bob", "battery-staple"));

        for (String name : new String[]{"alice", "bob"}) {
            String password = name.equals("alice") ? "correct-horse" : "battery-staple";
            LoginResult.MfaRequired challenge =
                    (LoginResult.MfaRequired) auth.login(new LoginRequest(name, password, ctx));
            expectFailure(() -> auth.completeMfa(
                    new MfaVerifyRequest(challenge.challengeToken(), "not-the-code")), "wrong MFA code");
            AuthSession session = auth.completeMfa(
                    new MfaVerifyRequest(challenge.challengeToken(), codes.get(name)));

            Identity who = auth.verify(session.accessToken().value());
            System.out.println(name + " profile:read -> " + authz.isAllowed(who, profileRead));
            System.out.println(name + " users:manage -> " + authz.isAllowed(who, usersManage));

            AuthSession refreshed = auth.refresh(session.refreshToken());
            expectFailure(() -> auth.verify(session.accessToken().value()), "old access token");
            expectFailure(() -> auth.refresh(session.refreshToken()), "reused refresh token");

            auth.logout(refreshed);
            expectFailure(() -> auth.verify(refreshed.accessToken().value()), "after logout");
        }

        try {
            auth.login(new LoginRequest("alice", "wrong-password", ctx));
        } catch (AuthException e) {
            System.out.println("failed = " + e.failure());
        }
    }

    private static void expectFailure(Runnable action, String label) {
        try {
            action.run();
            System.out.println("UNEXPECTED success: " + label);
        } catch (AuthException e) {
            System.out.println(label + " -> " + e.failure());
        }
    }
}
