package com.saps.auth.hexagonal.application.port.out;

import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;

/** Outbound port: how access tokens are created and validated. */
public interface TokenIssuer {

    AuthToken issue(String username);

    /** @throws com.saps.auth.api.AuthException INVALID_TOKEN or TOKEN_EXPIRED */
    Identity verify(String token);
}
