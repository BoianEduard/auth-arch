package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.api.AuthFailure;
import com.saps.auth.support.events.AuthEvent;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EventBusSinkTest {

    @Test
    void translatesEachFactIntoTheMatchingSharedEvent() {
        List<AuthEvent> published = new ArrayList<>();
        EventBusSink sink = new EventBusSink(published::add);
        Instant at = Instant.parse("2026-01-01T00:00:00Z");

        sink.userRegistered("alice", at);
        sink.loginSucceeded("alice", at);
        sink.loginFailed("bob", AuthFailure.INVALID_CREDENTIALS, at);
        sink.sessionRefreshed("alice", at);
        sink.sessionLoggedOut("alice", at);
        sink.mfaChallengeIssued("alice", at);
        sink.mfaCodeResent("alice", at);

        assertEquals(List.of(
                new AuthEvent.UserRegistered("alice", at),
                new AuthEvent.LoginSucceeded("alice", at),
                new AuthEvent.LoginFailed("bob", AuthFailure.INVALID_CREDENTIALS, at),
                new AuthEvent.SessionRefreshed("alice", at),
                new AuthEvent.SessionLoggedOut("alice", at),
                new AuthEvent.MfaChallengeIssued("alice", at),
                new AuthEvent.MfaCodeResent("alice", at)),
                published);
    }
}
