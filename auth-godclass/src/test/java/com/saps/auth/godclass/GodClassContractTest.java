package com.saps.auth.godclass;

import com.saps.auth.contract.AuthFixture;
import com.saps.auth.contract.AuthServiceContractTest;

import java.time.Clock;

/** Runs the shared contract on the god-class baseline. */
class GodClassContractTest extends AuthServiceContractTest {

    @Override
    protected AuthFixture createFixture(Clock clock) {
        AuthManager auth = AuthManager.getInstance();
        auth.reset(clock); // the only instance still has the state of the previous test
        return () -> auth;
    }
}
