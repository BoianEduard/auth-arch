package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.hexagonal.application.domain.RefreshSession;
import com.saps.auth.hexagonal.application.port.out.SessionStore;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Minimal fake of the SessionStore port. */
public final class FakeSessionStore implements SessionStore {

    private final Map<String, RefreshSession> sessions = new HashMap<>();
    private final Set<String> revoked = new HashSet<>();

    @Override
    public void save(String refreshTokenValue, RefreshSession session) {
        sessions.put(refreshTokenValue, session);
    }

    @Override
    public Optional<RefreshSession> find(String refreshTokenValue) {
        return Optional.ofNullable(sessions.get(refreshTokenValue));
    }

    @Override
    public boolean remove(String refreshTokenValue, RefreshSession expected) {
        return sessions.remove(refreshTokenValue, expected);
    }

    @Override
    public void revokeAccessToken(String accessTokenValue) {
        revoked.add(accessTokenValue);
    }

    @Override
    public boolean isRevoked(String accessTokenValue) {
        return revoked.contains(accessTokenValue);
    }
}
