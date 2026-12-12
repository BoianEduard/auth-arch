package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.hexagonal.application.domain.MfaChallenge;
import com.saps.auth.hexagonal.application.port.out.MfaChallengeStore;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/** Minimal fake of the MfaChallengeStore port. */
public final class FakeMfaChallengeStore implements MfaChallengeStore {

    private final Map<String, MfaChallenge> challenges = new HashMap<>();
    private final Map<String, String> registrationChallenges = new HashMap<>();

    @Override
    public void save(String challengeToken, MfaChallenge challenge) {
        challenges.put(challengeToken, challenge);
    }

    @Override
    public Optional<MfaChallenge> find(String challengeToken) {
        return Optional.ofNullable(challenges.get(challengeToken));
    }

    @Override
    public boolean remove(String challengeToken, MfaChallenge expected) {
        return challenges.remove(challengeToken, expected);
    }

    @Override
    public boolean replace(String challengeToken, MfaChallenge expected, MfaChallenge renewed) {
        return challenges.replace(challengeToken, expected, renewed);
    }

    @Override
    public void rememberRegistrationChallenge(String username, String challengeToken) {
        registrationChallenges.put(username, challengeToken);
    }

    @Override
    public Optional<String> takeRegistrationChallenge(String username) {
        return Optional.ofNullable(registrationChallenges.remove(username));
    }
}
