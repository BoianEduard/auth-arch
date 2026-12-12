package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.api.AuthFailure;
import com.saps.auth.hexagonal.application.port.out.EventSink;
import com.saps.auth.support.events.AuthEvent;
import com.saps.auth.support.events.AuthEventPublisher;

import java.time.Instant;

/**
 * Translates the core's facts into the shared {@link AuthEvent} types and
 * publishes them on the shared event bus, so existing listeners (for example
 * the default-role assigner) keep working unchanged.
 */
public final class EventBusSink implements EventSink {

    private final AuthEventPublisher publisher;

    public EventBusSink(AuthEventPublisher publisher) {
        this.publisher = publisher;
    }

    @Override
    public void userRegistered(String username, Instant at) {
        publisher.publish(new AuthEvent.UserRegistered(username, at));
    }

    @Override
    public void loginSucceeded(String username, Instant at) {
        publisher.publish(new AuthEvent.LoginSucceeded(username, at));
    }

    @Override
    public void loginFailed(String username, AuthFailure reason, Instant at) {
        publisher.publish(new AuthEvent.LoginFailed(username, reason, at));
    }

    @Override
    public void sessionRefreshed(String username, Instant at) {
        publisher.publish(new AuthEvent.SessionRefreshed(username, at));
    }

    @Override
    public void sessionLoggedOut(String username, Instant at) {
        publisher.publish(new AuthEvent.SessionLoggedOut(username, at));
    }

    @Override
    public void mfaChallengeIssued(String username, Instant at) {
        publisher.publish(new AuthEvent.MfaChallengeIssued(username, at));
    }

    @Override
    public void mfaCodeResent(String username, Instant at) {
        publisher.publish(new AuthEvent.MfaCodeResent(username, at));
    }
}
