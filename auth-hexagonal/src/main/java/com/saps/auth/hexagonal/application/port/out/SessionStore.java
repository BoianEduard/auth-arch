package com.saps.auth.hexagonal.application.port.out;

import com.saps.auth.hexagonal.application.domain.RefreshSession;

import java.util.Optional;

/**
 * Outbound port: server-side session state (live refresh sessions and
 * revoked access tokens). In the layered variant this state lives inside the
 * service class; here the core only sees this interface.
 */
public interface SessionStore {

    void save(String refreshTokenValue, RefreshSession session);

    Optional<RefreshSession> find(String refreshTokenValue);

    /** Removes the session only if it is still the expected one (atomic). */
    boolean remove(String refreshTokenValue, RefreshSession expected);

    void revokeAccessToken(String accessTokenValue);

    boolean isRevoked(String accessTokenValue);
}
