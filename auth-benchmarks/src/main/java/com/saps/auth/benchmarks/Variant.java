package com.saps.auth.benchmarks;

import com.saps.auth.api.AuthService;
import com.saps.auth.eventdriven.service.EventDrivenAuthService;
import com.saps.auth.godclass.AuthManager;
import com.saps.auth.hexagonal.HexagonalAuthFactory;
import com.saps.auth.layered.service.LayeredAuthService;
import com.saps.auth.support.events.AuthEventPublisher;
import com.saps.auth.support.events.SimpleEventBus;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.rbac.DefaultRoleAssigner;
import com.saps.auth.support.rbac.InMemoryRoleAssignmentRepository;
import com.saps.auth.support.token.HmacTokenService;
import com.saps.auth.support.token.TokenService;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.function.BiConsumer;

/**
 * Builds each variant with the same configuration: in-memory storage, salted
 * SHA-256, HMAC tokens valid for 15 minutes, the system clock and one reaction
 * to registration (the default role).
 */
public enum Variant {

    GOD_CLASS {
        @Override
        AuthService create(BiConsumer<String, String> mfaCodeDelivery) {
            AuthManager manager = AuthManager.getInstance();
            manager.reset(CLOCK, mfaCodeDelivery);
            return manager;
        }
    },

    LAYERED {
        @Override
        AuthService create(BiConsumer<String, String> mfaCodeDelivery) {
            return new LayeredAuthService(
                    new com.saps.auth.layered.data.InMemoryUserRepository(),
                    new Sha256SaltedHasher(), tokens(), events(), mfaCodeDelivery, CLOCK);
        }
    },

    HEXAGONAL {
        @Override
        AuthService create(BiConsumer<String, String> mfaCodeDelivery) {
            return HexagonalAuthFactory.create(CLOCK, events(), mfaCodeDelivery);
        }
    },

    EVENT_DRIVEN {
        @Override
        AuthService create(BiConsumer<String, String> mfaCodeDelivery) {
            return new EventDrivenAuthService(
                    new com.saps.auth.eventdriven.data.InMemoryUserRepository(),
                    new Sha256SaltedHasher(), tokens(), events(), mfaCodeDelivery, CLOCK);
        }
    };

    private static final Clock CLOCK = Clock.systemUTC();

    /** A new service without users. The delivery is used only by variants with MFA. */
    abstract AuthService create(BiConsumer<String, String> mfaCodeDelivery);

    private static TokenService tokens() {
        return new HmacTokenService("dev-secret-change-me".getBytes(StandardCharsets.UTF_8),
                Duration.ofMinutes(15), CLOCK);
    }

    static AuthEventPublisher events() {
        SimpleEventBus bus = new SimpleEventBus();
        bus.subscribe(new DefaultRoleAssigner(new InMemoryRoleAssignmentRepository(), "USER"));
        return bus;
    }
}
