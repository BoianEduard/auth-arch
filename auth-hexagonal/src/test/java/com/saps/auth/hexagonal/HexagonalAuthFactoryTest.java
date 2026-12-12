package com.saps.auth.hexagonal;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.hexagonal.testsupport.MutableClock;
import com.saps.auth.support.events.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Smoke test of the wired variant: real adapters and the real shared strategies. */
class HexagonalAuthFactoryTest {

    @Test
    void fullSessionLifecycleWorksWithTheRealAdapters() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        List<AuthEvent> published = new ArrayList<>();
        AuthService auth = HexagonalAuthFactory.create(clock, published::add);

        auth.register(new RegisterRequest("alice", "correct-horse"));
        LoginResult result = auth.login(
                new LoginRequest("alice", "correct-horse", RequestContext.unknown()));
        AuthSession first = assertInstanceOf(LoginResult.Authenticated.class, result).session();
        assertEquals("alice", auth.verify(first.accessToken().value()).username());

        AuthSession second = auth.refresh(first.refreshToken());
        assertThrows(AuthException.class, () -> auth.verify(first.accessToken().value()));

        auth.logout(second);
        AuthException afterLogout = assertThrows(AuthException.class,
                () -> auth.verify(second.accessToken().value()));
        assertEquals(AuthFailure.INVALID_TOKEN, afterLogout.failure());

        assertEquals(
                List.of("UserRegistered", "LoginSucceeded", "SessionRefreshed", "SessionLoggedOut"),
                published.stream().map(e -> e.getClass().getSimpleName()).toList());
    }

    @Test
    void eachFactoryCallReturnsAnIndependentService() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        AuthService one = HexagonalAuthFactory.create(clock);
        AuthService two = HexagonalAuthFactory.create(clock);

        one.register(new RegisterRequest("alice", "correct-horse"));

        // the same name is free in the second service: no shared state
        two.register(new RegisterRequest("alice", "correct-horse"));
    }
}
