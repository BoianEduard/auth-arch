package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.RefreshSession;
import com.saps.auth.hexagonal.application.port.out.SessionStore;

import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemorySessionStore implements SessionStore {

    private final ConcurrentHashMap<String, RefreshSession> refreshSessions = new ConcurrentHashMap<>();
    private final Set<String> revokedAccessTokens = ConcurrentHashMap.newKeySet();

    @Override
    public void save(String refreshTokenValue, RefreshSession session) {
        refreshSessions.put(refreshTokenValue, session);
    }

    @Override
    public Optional<RefreshSession> find(String refreshTokenValue) {
        return Optional.ofNullable(refreshSessions.get(refreshTokenValue));
    }

    @Override
    public boolean remove(String refreshTokenValue, RefreshSession expected) {
        return refreshSessions.remove(refreshTokenValue, expected);
    }

    @Override
    public void revokeAccessToken(String accessTokenValue) {
        revokedAccessTokens.add(accessTokenValue);
    }

    @Override
    public boolean isRevoked(String accessTokenValue) {
        return revokedAccessTokens.contains(accessTokenValue);
    }
}
