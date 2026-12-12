package com.saps.auth.godclass;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.Permission;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;

import java.time.Clock;
import java.util.HashMap;
import java.util.Map;

/**
 * Scripted console demo of the god-class baseline. The only thing to configure
 * is how MFA codes are sent; everything else is inside AuthManager.
 */
public final class Demo {

    private Demo() {
    }

    public static void main(String[] args) {
        AuthManager auth = AuthManager.getInstance();
        Map<String, String> mfaCodes = new HashMap<>();
        auth.reset(Clock.systemUTC(), (username, code) -> {
            System.out.println("MFA code for " + username + ": " + code);
            mfaCodes.put(username, code);
        });
        Permission profileRead = Permission.of("profile:read");
        Permission usersManage = Permission.of("users:manage");
        RequestContext ctx = new RequestContext("127.0.0.1");

        auth.register(new RegisterRequest("alice", "correct-horse"));
        auth.assignRole("alice", "ADMIN");
        auth.register(new RegisterRequest("bob", "battery-staple"));

        for (String name : new String[]{"alice", "bob"}) {
            String password = name.equals("alice") ? "correct-horse" : "battery-staple";
            LoginResult result = auth.login(new LoginRequest(name, password, ctx));
            String challenge = ((LoginResult.MfaRequired) result).challengeToken();
            AuthSession session = auth.completeMfa(new MfaVerifyRequest(challenge, mfaCodes.get(name)));

            Identity who = auth.verify(session.accessToken().value());
            System.out.println(name + " profile:read -> " + auth.isAllowed(who, profileRead));
            System.out.println(name + " users:manage -> " + auth.isAllowed(who, usersManage));

            AuthSession refreshed = auth.refresh(session.refreshToken());
            expectFailure(() -> auth.verify(session.accessToken().value()), "old access token");
            expectFailure(() -> auth.refresh(session.refreshToken()), "reused refresh token");

            auth.logout(refreshed);
            expectFailure(() -> auth.verify(refreshed.accessToken().value()), "after logout");
        }

        expectFailure(() -> auth.login(new LoginRequest("alice", "wrong-password", ctx)), "wrong password");
    }

    private static void expectFailure(Runnable action, String label) {
        try {
            action.run();
        } catch (AuthException e) {
            System.out.println(label + " -> " + e.failure());
            return;
        }
        throw new IllegalStateException("Expected a failure: " + label);
    }
}
