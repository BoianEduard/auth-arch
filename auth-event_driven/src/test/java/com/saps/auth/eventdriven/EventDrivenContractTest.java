package com.saps.auth.eventdriven;

import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;
import com.saps.auth.eventdriven.data.InMemoryUserRepository;
import com.saps.auth.eventdriven.service.EventDrivenAuthService;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.token.HmacTokenService;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Runs the shared contract on the event-driven variant. */
class EventDrivenContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        Map<String, String> deliveredCodes = new ConcurrentHashMap<>();
        MfaCapableAuthService auth = new EventDrivenAuthService(
                new InMemoryUserRepository(),
                new Sha256SaltedHasher(),
                new HmacTokenService("test-secret".getBytes(StandardCharsets.UTF_8),
                        Duration.ofMinutes(15), clock),
                new SimpleEventBus(),
                deliveredCodes::put,
                clock);

        return new AuthFixture() {
            @Override
            public MfaCapableAuthService service() {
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
