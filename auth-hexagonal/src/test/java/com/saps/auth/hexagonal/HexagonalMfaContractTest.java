package com.saps.auth.hexagonal;

import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.contract.MfaContractTest;
import com.saps.auth.contract.MfaFixture;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Runs the shared MFA contract on the hexagonal variant. */
class HexagonalMfaContractTest extends MfaContractTest {

    @Override
    protected MfaFixture createFixture(Clock clock) {
        Map<String, String> codes = new ConcurrentHashMap<>();
        MfaCapableAuthService auth = HexagonalAuthFactory.create(clock, event -> { }, codes::put);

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
