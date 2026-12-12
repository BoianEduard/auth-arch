package com.saps.auth.hexagonal.application.domain;

import java.time.Instant;

/** A live session, keyed in the store by its refresh token value. */
public record RefreshSession(String username, String accessToken, Instant expiresAt) {
}
