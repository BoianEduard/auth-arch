package com.saps.auth.eventdriven.data;

import java.time.Instant;

public record User(String username, String passwordHash, Instant createdAt) {
}
