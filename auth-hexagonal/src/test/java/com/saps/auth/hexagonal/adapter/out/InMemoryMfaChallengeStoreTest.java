package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.MfaChallenge;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class InMemoryMfaChallengeStoreTest {

    private final InMemoryMfaChallengeStore store = new InMemoryMfaChallengeStore();
    private final Instant expiry = Instant.parse("2026-01-01T00:00:15Z");
    private final MfaChallenge challenge = new MfaChallenge("alice", "123456", expiry);

    @Test
    void findsASavedChallenge() {
        store.save("token-1", challenge);

        assertEquals(challenge, store.find("token-1").orElseThrow());
        assertTrue(store.find("other").isEmpty());
    }

    @Test
    void removeSucceedsOnlyOnceForTheExpectedChallenge() {
        store.save("token-1", challenge);

        assertTrue(store.remove("token-1", challenge));
        assertFalse(store.remove("token-1", challenge));
    }

    @Test
    void replaceSwapsOnlyTheExpectedChallenge() {
        store.save("token-1", challenge);
        MfaChallenge renewed = new MfaChallenge("alice", "654321", expiry.plusSeconds(15));
        MfaChallenge stranger = new MfaChallenge("alice", "000000", expiry);

        assertFalse(store.replace("token-1", stranger, renewed));
        assertEquals(challenge, store.find("token-1").orElseThrow());

        assertTrue(store.replace("token-1", challenge, renewed));
        assertEquals(renewed, store.find("token-1").orElseThrow());
    }

    @Test
    void theRegistrationChallengeCanBeTakenOnlyOnce() {
        store.rememberRegistrationChallenge("alice", "token-1");

        assertEquals("token-1", store.takeRegistrationChallenge("alice").orElseThrow());
        assertTrue(store.takeRegistrationChallenge("alice").isEmpty());
        assertTrue(store.takeRegistrationChallenge("bob").isEmpty());
    }
}
