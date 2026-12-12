package com.saps.auth.contract;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult.MfaRequired;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The second factor, for variants that implement {@link MfaCapableAuthService}
 * (change request CR2). These variants run {@link AuthServiceContractTest} too.
 *
 * <p>The number of wrong codes is not limited anywhere yet, so the suite only
 * checks that one wrong code does not end the login.
 */
public abstract class MfaContractTest {

    private static final String USER = "alice";
    private static final String PASSWORD = "correct-horse";

    private MutableClock clock;
    private MfaFixture fixture;
    private MfaCapableAuthService auth;

    /** Builds the variant with no users; every expiry check has to use this clock. */
    protected abstract MfaFixture createFixture(Clock clock);

    @BeforeEach
    void createServiceWithOneUser() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        fixture = createFixture(clock);
        auth = fixture.service();
        auth.register(new RegisterRequest(USER, PASSWORD));
    }

    // ---- login ----

    @Test
    void loginAsksForTheCodeInsteadOfOpeningASession() {
        MfaRequired challenge = login();

        assertTrue(challenge.expiresAt().isAfter(clock.instant()));
        assertTrue(fixture.lastCode(USER).matches("\\d{6}"), "the code has six digits");
    }

    @Test
    void theDeliveredCodeOpensASession() {
        MfaRequired challenge = login();

        AuthSession session = complete(challenge, fixture.lastCode(USER));

        assertEquals(USER, auth.verify(session.accessToken().value()).username());
        assertDoesNotThrow(() -> auth.refresh(session.refreshToken()));
    }

    @Test
    void loginSoonAfterRegistrationUsesTheCodeSentAtRegistration() {
        String sentAtRegistration = fixture.lastCode(USER);

        MfaRequired challenge = login();

        assertEquals(sentAtRegistration, fixture.lastCode(USER), "no second code is sent");
        assertDoesNotThrow(() -> complete(challenge, sentAtRegistration));
    }

    @Test
    void loginLongAfterRegistrationSendsAFreshCode() {
        clock.advance(Duration.ofDays(1));

        MfaRequired challenge = login();

        assertTrue(challenge.expiresAt().isAfter(clock.instant()));
        assertDoesNotThrow(() -> complete(challenge, fixture.lastCode(USER)));
    }

    @Test
    void everyLaterLoginGetsItsOwnChallenge() {
        MfaRequired first = login();
        String firstCode = fixture.lastCode(USER);
        MfaRequired second = login();

        assertNotEquals(first.challengeToken(), second.challengeToken());
        assertDoesNotThrow(() -> complete(second, fixture.lastCode(USER)));
        assertDoesNotThrow(() -> complete(first, firstCode));
    }

    // ---- completeMfa ----

    @Test
    void completeRejectsMissingInput() {
        MfaRequired challenge = login();
        String code = fixture.lastCode(USER);

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.completeMfa(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.completeMfa(new MfaVerifyRequest(" ", code)));
        assertFailure(AuthFailure.INVALID_INPUT, () -> complete(challenge, null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> complete(challenge, " "));
    }

    @Test
    void aWrongCodeIsRejectedAndTheRightOneStillWorks() {
        MfaRequired challenge = login();
        String code = fixture.lastCode(USER);

        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(challenge, differentFrom(code)));

        assertDoesNotThrow(() -> complete(challenge, code));
    }

    @Test
    void anUnknownChallengeIsRejected() {
        login();

        assertFailure(AuthFailure.MFA_INVALID_CODE,
                () -> auth.completeMfa(new MfaVerifyRequest("unknown", fixture.lastCode(USER))));
    }

    @Test
    void aChallengeWorksOnlyOnce() {
        MfaRequired challenge = login();
        String code = fixture.lastCode(USER);
        complete(challenge, code);

        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(challenge, code));
    }

    @Test
    void aChallengeExpires() {
        MfaRequired challenge = login();

        clock.set(challenge.expiresAt());

        assertFailure(AuthFailure.MFA_CHALLENGE_EXPIRED, () -> complete(challenge, fixture.lastCode(USER)));
    }

    @Test
    void aChallengeWorksUntilJustBeforeItExpires() {
        MfaRequired challenge = login();

        clock.set(challenge.expiresAt().minusMillis(1));

        assertDoesNotThrow(() -> complete(challenge, fixture.lastCode(USER)));
    }

    // ---- resendMfa ----

    @Test
    void resendReplacesTheCodeOfTheSameChallenge() {
        MfaRequired challenge = login();
        String oldCode = fixture.lastCode(USER);

        MfaRequired renewed = resendUntilTheCodeChanges(challenge, oldCode);

        assertEquals(challenge.challengeToken(), renewed.challengeToken());
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(renewed, oldCode));
        assertDoesNotThrow(() -> complete(renewed, fixture.lastCode(USER)));
    }

    @Test
    void resendAlsoWorksForAnExpiredChallenge() {
        MfaRequired challenge = login();
        clock.set(challenge.expiresAt());

        MfaRequired renewed = auth.resendMfa(challenge.challengeToken());

        assertTrue(renewed.expiresAt().isAfter(clock.instant()));
        assertDoesNotThrow(() -> complete(renewed, fixture.lastCode(USER)));
    }

    @Test
    void resendRejectsMissingUnknownAndUsedChallenges() {
        MfaRequired challenge = login();
        complete(challenge, fixture.lastCode(USER));

        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.resendMfa(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> auth.resendMfa(" "));
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> auth.resendMfa("unknown"));
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> auth.resendMfa(challenge.challengeToken()));
    }

    // ---- helpers ----

    private MfaRequired login() {
        return assertInstanceOf(MfaRequired.class,
                auth.login(new LoginRequest(USER, PASSWORD, RequestContext.unknown())));
    }

    private AuthSession complete(MfaRequired challenge, String code) {
        return auth.completeMfa(new MfaVerifyRequest(challenge.challengeToken(), code));
    }

    /** Codes are random, so a new one is equal to the old one once in a million times. */
    private MfaRequired resendUntilTheCodeChanges(MfaRequired challenge, String oldCode) {
        MfaRequired renewed;
        do {
            renewed = auth.resendMfa(challenge.challengeToken());
        } while (fixture.lastCode(USER).equals(oldCode));
        return renewed;
    }

    private static String differentFrom(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }

    private static void assertFailure(AuthFailure expected, Executable action) {
        assertEquals(expected, assertThrows(AuthException.class, action).failure());
    }
}
