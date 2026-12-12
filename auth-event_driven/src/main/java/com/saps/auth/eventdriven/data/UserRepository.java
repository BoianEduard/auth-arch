package com.saps.auth.eventdriven.data;

import java.util.Optional;

public interface UserRepository {

    Optional<User> findByUsername(String username);

    boolean saveIfAbsent(User user);
}
