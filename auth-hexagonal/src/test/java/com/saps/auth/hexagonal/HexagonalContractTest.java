package com.saps.auth.hexagonal;

import com.saps.auth.api.AuthService;
import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;

import java.time.Clock;

/** Runs the shared contract on the hexagonal variant. */
class HexagonalContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        AuthService auth = HexagonalAuthFactory.create(clock);
        return () -> auth;
    }
}
