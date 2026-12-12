package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.hexagonal.application.port.out.TokenIssuer;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/** Fake token issuer: sequential opaque tokens that expire after 15 minutes. */
public final class FakeTokenIssuer implements TokenIssuer {

    private final Clock clock;
    private final Map<String, Identity> issued = new HashMap<>();
    private int counter;

    public FakeTokenIssuer(Clock clock) {
        this.clock = clock;
    }

    @Override
    public AuthToken issue(String username) {
        Instant expiresAt = clock.instant().plus(Duration.ofMinutes(15));
        String value = "access-" + (++counter);
        issued.put(value, new Identity(username, expiresAt));
        return new AuthToken(value, expiresAt);
    }

    @Override
    public Identity verify(String token) {
        Identity identity = token == null ? null : issued.get(token);
        if (identity == null) {
            throw new AuthException(AuthFailure.INVALID_TOKEN, "Invalid token");
        }
        if (!clock.instant().isBefore(identity.expiresAt())) {
            throw new AuthException(AuthFailure.TOKEN_EXPIRED, "Token expired");
        }
        return identity;
    }
}
