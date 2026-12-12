package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.hexagonal.application.domain.User;
import com.saps.auth.hexagonal.application.port.out.UserStore;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/** Minimal fake of the UserStore port: a plain map, no infrastructure. */
public final class FakeUserStore implements UserStore {

    private final Map<String, User> users = new HashMap<>();

    @Override
    public Optional<User> findByUsername(String username) {
        return Optional.ofNullable(users.get(username));
    }

    @Override
    public boolean saveIfAbsent(User user) {
        return users.putIfAbsent(user.username(), user) == null;
    }
}
