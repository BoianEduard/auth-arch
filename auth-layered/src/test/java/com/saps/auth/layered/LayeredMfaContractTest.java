package com.saps.auth.layered;

import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.contract.MfaContractTest;
import com.saps.auth.contract.MfaFixture;
import com.saps.auth.layered.data.InMemoryUserRepository;
import com.saps.auth.layered.service.LayeredAuthService;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.token.HmacTokenService;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/** Runs the shared MFA contract on the layered variant. */
class LayeredMfaContractTest extends MfaContractTest {

    @Override
    protected MfaFixture createFixture(Clock clock) {
        Map<String, String> codes = new HashMap<>();
        MfaCapableAuthService auth = new LayeredAuthService(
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
