package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.hexagonal.application.port.out.TokenIssuer;
import com.saps.auth.support.token.TokenService;

/** Adapts the shared token service from auth-support to the core's port. */
public final class HmacTokenAdapter implements TokenIssuer {

    private final TokenService delegate;

    public HmacTokenAdapter(TokenService delegate) {
        this.delegate = delegate;
    }

    @Override
    public AuthToken issue(String username) {
        return delegate.issue(username);
    }

    @Override
    public Identity verify(String token) {
        return delegate.verify(token);
    }
}
