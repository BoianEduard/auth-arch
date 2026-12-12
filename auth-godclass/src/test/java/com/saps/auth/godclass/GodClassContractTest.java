package com.saps.auth.godclass;

import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Runs the shared contract on the god-class baseline. */
class GodClassContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        Map<String, String> codes = new ConcurrentHashMap<>();
        AuthManager auth = AuthManager.getInstance();
        auth.reset(clock, codes::put); // the only instance still has the state of the previous test

        return new AuthFixture() {
            @Override
            public AuthService service() {
                return auth;
            }

            @Override
            public AuthSession openSession(String username, String password) {
                LoginResult.MfaRequired challenge = (LoginResult.MfaRequired) auth.login(
                        new LoginRequest(username, password, RequestContext.unknown()));
                return auth.completeMfa(new MfaVerifyRequest(challenge.challengeToken(), codes.get(username)));
            }
        };
    }
}
