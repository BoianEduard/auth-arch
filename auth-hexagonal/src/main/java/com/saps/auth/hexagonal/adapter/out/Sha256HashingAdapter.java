package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.port.out.PasswordHashing;
import com.saps.auth.support.hashing.PasswordHasher;

/** Adapts the shared hashing strategy from auth-support to the core's port. */
public final class Sha256HashingAdapter implements PasswordHashing {

    private final PasswordHasher delegate;

    public Sha256HashingAdapter(PasswordHasher delegate) {
        this.delegate = delegate;
    }

    @Override
    public String hash(String password) {
        return delegate.hash(password);
    }

    @Override
    public boolean verify(String password, String storedHash) {
        return delegate.verify(password, storedHash);
    }
}
