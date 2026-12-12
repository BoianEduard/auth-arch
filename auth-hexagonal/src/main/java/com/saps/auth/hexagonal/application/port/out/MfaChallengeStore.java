package com.saps.auth.hexagonal.application.port.out;

import com.saps.auth.hexagonal.application.domain.MfaChallenge;

import java.util.Optional;

/**
 * Outbound port: pending MFA challenges, keyed by challenge token. Kept apart
 * from {@link SessionStore} because a challenge is not a session: it exists
 * before the user is authenticated and disappears when it is completed.
 */
public interface MfaChallengeStore {

    void save(String challengeToken, MfaChallenge challenge);

    Optional<MfaChallenge> find(String challengeToken);

    /** Removes the challenge only if it is still the expected one (atomic). */
    boolean remove(String challengeToken, MfaChallenge expected);

    /** Swaps the challenge only if it is still the expected one (atomic). */
    boolean replace(String challengeToken, MfaChallenge expected, MfaChallenge renewed);

    /** Remembers the challenge that was sent when the user registered. */
    void rememberRegistrationChallenge(String username, String challengeToken);

    /** Returns and forgets the registration challenge of this user, if there is one. */
    Optional<String> takeRegistrationChallenge(String username);
}
