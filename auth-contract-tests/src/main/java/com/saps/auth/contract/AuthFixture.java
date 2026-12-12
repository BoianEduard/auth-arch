package com.saps.auth.contract;

import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.RequestContext;

/**
 * What a variant gives to the shared contract suite. A variant without MFA only
 * has to return its service.
 */
@FunctionalInterface
public interface AuthFixture {

    /** The configured service. It has no users when the test starts. */
    AuthService service();

    /**
     * Logs in with valid credentials and returns the session. A variant that
     * asks for a second factor overrides this method and completes the challenge.
     */
    default AuthSession openSession(String username, String password) {
        LoginResult result = service().login(
                new LoginRequest(username, password, RequestContext.unknown()));
        if (result instanceof LoginResult.Authenticated authenticated) {
            return authenticated.session();
        }
        throw new IllegalStateException(
                "login returned " + result + "; override openSession to complete it");
    }
}
