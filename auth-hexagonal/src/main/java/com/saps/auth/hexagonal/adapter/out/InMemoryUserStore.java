package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.domain.User;
import com.saps.auth.hexagonal.application.port.out.UserStore;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryUserStore implements UserStore {

    private final ConcurrentHashMap<String, User> store = new ConcurrentHashMap<>();

    @Override
    public Optional<User> findByUsername(String username) {
        return Optional.ofNullable(store.get(username));
    }

    @Override
    public boolean saveIfAbsent(User user) {
        return store.putIfAbsent(user.username(), user) == null;
    }
}
