package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.MfaChallenge;
import com.saps.auth.hexagonal.application.port.out.MfaChallengeStore;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryMfaChallengeStore implements MfaChallengeStore {

    private final ConcurrentHashMap<String, MfaChallenge> challenges = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, String> registrationChallenges = new ConcurrentHashMap<>();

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
