package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.User;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemoryUserStoreTest {

    private final InMemoryUserStore store = new InMemoryUserStore();
    private final Instant now = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void findsASavedUser() {
        User alice = new User("alice", "hash-1", now);

        assertTrue(store.saveIfAbsent(alice));

        assertEquals(alice, store.findByUsername("alice").orElseThrow());
    }

    @Test
    void doesNotOverwriteAnExistingUser() {
        User first = new User("alice", "hash-1", now);
        User second = new User("alice", "hash-2", now);
        store.saveIfAbsent(first);

        assertFalse(store.saveIfAbsent(second));

        assertEquals(first, store.findByUsername("alice").orElseThrow());
    }

    @Test
    void returnsEmptyForAnUnknownUser() {
        assertTrue(store.findByUsername("nobody").isEmpty());
    }
}
