package com.saps.auth.eventdriven;

import com.saps.auth.api.AuthService;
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

/** Runs the shared contract on the event-driven variant. */
class EventDrivenContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        AuthService auth = new EventDrivenAuthService(
                new InMemoryUserRepository(),
                new Sha256SaltedHasher(),
                new HmacTokenService("test-secret".getBytes(StandardCharsets.UTF_8),
                        Duration.ofMinutes(15), clock),
                new SimpleEventBus(),
                clock);
        return () -> auth;
    }
}
