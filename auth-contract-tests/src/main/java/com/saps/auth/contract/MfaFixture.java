package com.saps.auth.contract;

import com.saps.auth.api.MfaCapableAuthService;

/** What a variant with MFA gives to {@link MfaContractTest}. */
public interface MfaFixture {

    /** The configured service. It has no users when the test starts. */
    MfaCapableAuthService service();

    /** The last code delivered to this user, or null if there was none. */
    String lastCode(String username);
}
