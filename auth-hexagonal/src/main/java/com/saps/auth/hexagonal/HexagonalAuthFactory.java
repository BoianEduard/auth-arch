package com.saps.auth.hexagonal;

import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.hexagonal.adapter.out.CallbackMfaCodeSender;
import com.saps.auth.hexagonal.adapter.out.EventBusSink;
import com.saps.auth.hexagonal.adapter.out.HmacTokenAdapter;
import com.saps.auth.hexagonal.adapter.out.InMemoryMfaChallengeStore;
import com.saps.auth.hexagonal.adapter.out.InMemorySessionStore;
import com.saps.auth.hexagonal.adapter.out.InMemoryUserStore;
import com.saps.auth.hexagonal.adapter.out.Sha256HashingAdapter;
import com.saps.auth.hexagonal.application.AuthApplicationService;
import com.saps.auth.support.events.AuthEventPublisher;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.token.HmacTokenService;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.function.BiConsumer;

/**
 * Composition root of the hexagonal variant: the only place that knows both
 * the core and the concrete adapters. Contract tests and benchmarks obtain a
 * configured service from here.
 */
public final class HexagonalAuthFactory {

    private static final Duration ACCESS_TOKEN_TTL = Duration.ofMinutes(15);

    private HexagonalAuthFactory() {
    }

    /**
     * In-memory adapters, fresh random token secret. Events go to {@code events}
     * and every MFA code goes to {@code mfaCodeDelivery} (username, code).
     */
    public static MfaCapableAuthService create(Clock clock,
                                               AuthEventPublisher events,
                                               BiConsumer<String, String> mfaCodeDelivery) {
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);

        return new AuthApplicationService(
                new InMemoryUserStore(),
                new Sha256HashingAdapter(new Sha256SaltedHasher()),
                new HmacTokenAdapter(new HmacTokenService(secret, ACCESS_TOKEN_TTL, clock)),
                new InMemorySessionStore(),
                new InMemoryMfaChallengeStore(),
                new CallbackMfaCodeSender(mfaCodeDelivery),
                new EventBusSink(events),
                clock);
    }
}
