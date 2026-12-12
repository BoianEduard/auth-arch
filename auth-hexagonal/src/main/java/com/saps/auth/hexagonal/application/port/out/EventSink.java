package com.saps.auth.hexagonal.application.port.out;

import com.saps.auth.api.AuthFailure;

import java.time.Instant;

/**
 * Outbound port: tells the outside world what happened. The core describes
 * facts in its own terms; the adapter decides how they are delivered.
 */
public interface EventSink {

    void userRegistered(String username, Instant at);

    void loginSucceeded(String username, Instant at);

    void loginFailed(String username, AuthFailure reason, Instant at);

    void sessionRefreshed(String username, Instant at);

    void sessionLoggedOut(String username, Instant at);

    void mfaChallengeIssued(String username, Instant at);

    void mfaCodeResent(String username, Instant at);
}
