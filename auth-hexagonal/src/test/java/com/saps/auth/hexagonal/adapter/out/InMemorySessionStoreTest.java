package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.RefreshSession;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemorySessionStoreTest {

    private final InMemorySessionStore store = new InMemorySessionStore();
    private final Instant expiry = Instant.parse("2026-02-01T00:00:00Z");
    private final RefreshSession session = new RefreshSession("alice", "access-1", expiry);

    @Test
    void findsASavedSession() {
        store.save("refresh-1", session);

        assertEquals(session, store.find("refresh-1").orElseThrow());
        assertTrue(store.find("other").isEmpty());
    }

    @Test
    void removeSucceedsOnlyOnceForTheExpectedSession() {
        store.save("refresh-1", session);

        assertTrue(store.remove("refresh-1", session));
        assertFalse(store.remove("refresh-1", session));
        assertTrue(store.find("refresh-1").isEmpty());
    }

    @Test
    void removeDoesNothingWhenTheStoredSessionIsDifferent() {
        store.save("refresh-1", session);
        RefreshSession other = new RefreshSession("alice", "access-2", expiry);

        assertFalse(store.remove("refresh-1", other));
        assertEquals(session, store.find("refresh-1").orElseThrow());
    }

    @Test
    void remembersRevokedAccessTokens() {
        assertFalse(store.isRevoked("access-1"));

        store.revokeAccessToken("access-1");

        assertTrue(store.isRevoked("access-1"));
        assertFalse(store.isRevoked("access-2"));
    }
}
