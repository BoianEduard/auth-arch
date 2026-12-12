package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.api.AuthFailure;
import com.saps.auth.hexagonal.application.port.out.EventSink;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Records every reported fact as a short string such as "loginFailed:alice:INVALID_CREDENTIALS". */
public final class RecordingEventSink implements EventSink {

    private final List<String> events = new ArrayList<>();

    public List<String> events() {
        return List.copyOf(events);
    }

    @Override
    public void userRegistered(String username, Instant at) {
        events.add("userRegistered:" + username);
    }

    @Override
    public void loginSucceeded(String username, Instant at) {
        events.add("loginSucceeded:" + username);
    }

    @Override
    public void loginFailed(String username, AuthFailure reason, Instant at) {
        events.add("loginFailed:" + username + ":" + reason);
    }

    @Override
    public void sessionRefreshed(String username, Instant at) {
        events.add("sessionRefreshed:" + username);
    }

    @Override
    public void sessionLoggedOut(String username, Instant at) {
        events.add("sessionLoggedOut:" + username);
    }

    @Override
    public void mfaChallengeIssued(String username, Instant at) {
        events.add("mfaChallengeIssued:" + username);
    }

    @Override
    public void mfaCodeResent(String username, Instant at) {
        events.add("mfaCodeResent:" + username);
    }
}
