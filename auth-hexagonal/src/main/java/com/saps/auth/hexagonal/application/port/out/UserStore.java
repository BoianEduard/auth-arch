package com.saps.auth.hexagonal.application.port.out;

import com.saps.auth.hexagonal.application.domain.User;

import java.util.Optional;

/** Outbound port: where accounts are kept. */
public interface UserStore {

    Optional<User> findByUsername(String username);

    /** @return false if the username is already taken */
    boolean saveIfAbsent(User user);
}
