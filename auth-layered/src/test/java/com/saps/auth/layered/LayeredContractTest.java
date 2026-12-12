package com.saps.auth.layered;

import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;
import com.saps.auth.layered.data.InMemoryUserRepository;
import com.saps.auth.layered.service.LayeredAuthService;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.token.HmacTokenService;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Runs the shared contract on the layered variant, which always asks for an MFA code. */
class LayeredContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        Map<String, String> deliveredCodes = new ConcurrentHashMap<>();
        LayeredAuthService auth = new LayeredAuthService(
                new InMemoryUserRepository(),
                new Sha256SaltedHasher(),
                new HmacTokenService("test-secret".getBytes(StandardCharsets.UTF_8),
                        Duration.ofMinutes(15), clock),
                new SimpleEventBus(),
                deliveredCodes::put,
                clock);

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
