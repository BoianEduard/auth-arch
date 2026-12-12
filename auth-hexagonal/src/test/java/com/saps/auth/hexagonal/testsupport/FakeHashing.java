package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.hexagonal.application.port.out.PasswordHashing;

/** Fake hashing: reversible and instant, enough to tell "hashed" from "plain". */
public final class FakeHashing implements PasswordHashing {

    @Override
    public String hash(String password) {
        return "hashed:" + password;
    }

    @Override
    public boolean verify(String password, String storedHash) {
        return password != null && hash(password).equals(storedHash);
    }
}
