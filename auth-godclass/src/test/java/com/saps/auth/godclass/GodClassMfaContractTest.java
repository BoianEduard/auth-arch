package com.saps.auth.godclass;

import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.contract.MfaContractTest;
import com.saps.auth.contract.MfaFixture;

import java.time.Clock;
import java.util.HashMap;
import java.util.Map;

/** Runs the shared MFA contract on the god-class baseline. */
class GodClassMfaContractTest extends MfaContractTest {

    @Override
    protected MfaFixture createFixture(Clock clock) {
        Map<String, String> codes = new HashMap<>();
        AuthManager auth = AuthManager.getInstance();
        auth.reset(clock, codes::put);

        return new MfaFixture() {
            @Override
            public MfaCapableAuthService service() {
                return auth;
            }

            @Override
            public String lastCode(String username) {
                return codes.get(username);
            }
        };
    }
}
