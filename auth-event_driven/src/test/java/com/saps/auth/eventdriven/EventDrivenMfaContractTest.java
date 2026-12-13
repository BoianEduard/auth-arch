package com.saps.auth.eventdriven;

import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.contract.MfaContractTest;
import com.saps.auth.contract.MfaFixture;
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

/** Runs the shared MFA contract on the event-driven variant. */
class EventDrivenMfaContractTest extends MfaContractTest {

    @Override
    protected MfaFixture createFixture(Clock clock) {
        Map<String, String> codes = new ConcurrentHashMap<>();
        MfaCapableAuthService auth = new EventDrivenAuthService(
                new InMemoryUserRepository(),
                new Sha256SaltedHasher(),
                new HmacTokenService("test-secret".getBytes(StandardCharsets.UTF_8),
                        Duration.ofMinutes(15), clock),
                new SimpleEventBus(),
                codes::put,
                clock);

        return new MfaFixture() {
            @Override
            public MfaCapableAuthService service() {
                return auth;
            }

            @Override
            public String lastCode(String username) {
                return codes.get(username);
            }
        };
    }
}
