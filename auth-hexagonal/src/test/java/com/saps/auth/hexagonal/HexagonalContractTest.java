package com.saps.auth.hexagonal;

import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Runs the shared contract on the hexagonal variant, which always asks for an MFA code. */
class HexagonalContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        Map<String, String> deliveredCodes = new ConcurrentHashMap<>();
        MfaCapableAuthService auth = HexagonalAuthFactory.create(clock, event -> { }, deliveredCodes::put);

        return new AuthFixture() {
            @Override
            public AuthService service() {
                return auth;
            }

            @Override
            public AuthSession openSession(String username, String password) {
                LoginResult.MfaRequired challenge = (LoginResult.MfaRequired) auth.login(
                        new LoginRequest(username, password, RequestContext.unknown()));
                return auth.completeMfa(new MfaVerifyRequest(
                        challenge.challengeToken(), deliveredCodes.get(username)));
            }
        };
    }
}
