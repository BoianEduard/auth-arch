package com.saps.auth.hexagonal.application.domain;

import java.time.Instant;

public record User(String username, String passwordHash, Instant createdAt) {
}
