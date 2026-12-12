package com.saps.auth.hexagonal.application.domain;

import java.time.Instant;

/** A pending second factor: who it is for, the code that was sent, and when it stops working. */
public record MfaChallenge(String username, String code, Instant expiresAt) {
}
