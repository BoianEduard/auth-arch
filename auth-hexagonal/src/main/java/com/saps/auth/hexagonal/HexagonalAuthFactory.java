package com.saps.auth.hexagonal;

import com.saps.auth.api.AuthService;
import com.saps.auth.hexagonal.adapter.out.EventBusSink;
import com.saps.auth.hexagonal.adapter.out.HmacTokenAdapter;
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

/**
 * Composition root of the hexagonal variant: the only place that knows both
 * the core and the concrete adapters. Contract tests and benchmarks obtain a
 * configured {@link AuthService} from here.
 */
public final class HexagonalAuthFactory {

    private static final Duration ACCESS_TOKEN_TTL = Duration.ofMinutes(15);

    private HexagonalAuthFactory() {
    }

    /** In-memory adapters, fresh random token secret, events discarded. */
    public static AuthService create(Clock clock) {
        return create(clock, event -> { });
    }

    /** In-memory adapters, fresh random token secret, events sent to {@code events}. */
    public static AuthService create(Clock clock, AuthEventPublisher events) {
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);

        return new AuthApplicationService(
                new InMemoryUserStore(),
                new Sha256HashingAdapter(new Sha256SaltedHasher()),
                new HmacTokenAdapter(new HmacTokenService(secret, ACCESS_TOKEN_TTL, clock)),
                new InMemorySessionStore(),
                new EventBusSink(events),
                clock);
    }
}
