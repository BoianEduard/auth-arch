package com.saps.auth.hexagonal.application;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import com.saps.auth.contract.MutableClock;
import com.saps.auth.hexagonal.testsupport.FakeHashing;
import com.saps.auth.hexagonal.testsupport.FakeMfaChallengeStore;
import com.saps.auth.hexagonal.testsupport.FakeSessionStore;
import com.saps.auth.hexagonal.testsupport.FakeTokenIssuer;
import com.saps.auth.hexagonal.testsupport.FakeUserStore;
import com.saps.auth.hexagonal.testsupport.RecordingEventSink;
import com.saps.auth.hexagonal.testsupport.RecordingMfaCodeSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The second factor (CR2) tested in the core alone: the code sender and the challenge store are fakes. */
class MfaApplicationServiceTest {

    private static final String PASSWORD = "correct-horse";
    private static final RequestContext CTX = new RequestContext("127.0.0.1");

    private MutableClock clock;
    private RecordingMfaCodeSender codes;
    private RecordingEventSink events;
    private AuthApplicationService service;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        codes = new RecordingMfaCodeSender();
        events = new RecordingEventSink();
        service = new AuthApplicationService(
                new FakeUserStore(),
                new FakeHashing(),
                new FakeTokenIssuer(clock),
                new FakeSessionStore(),
                new FakeMfaChallengeStore(),
                codes,
                events,
                clock);
        service.register(new RegisterRequest("alice", PASSWORD));
    }

    // ---- code delivery ----

    @Test
    void registrationSendsASixDigitCode() {
        assertTrue(codes.lastCode("alice").matches("\\d{6}"));
        assertEquals(1, codes.sentCount());
    }

    @Test
    void loginSoonAfterRegistrationReusesTheCodeSentAtRegistration() {
        String sentAtRegistration = codes.lastCode("alice");

        LoginResult.MfaRequired challenge = login();

        assertEquals(1, codes.sentCount());
        assertDoesNotThrow(() -> complete(challenge, sentAtRegistration));
    }

    @Test
    void loginAfterTheRegistrationCodeExpiredSendsAFreshCode() {
        clock.advance(Duration.ofMinutes(1));

        LoginResult.MfaRequired challenge = login();

        assertEquals(2, codes.sentCount());
        assertTrue(challenge.expiresAt().isAfter(clock.instant()));
        assertDoesNotThrow(() -> complete(challenge, codes.lastCode("alice")));
    }

    @Test
    void everyLaterLoginGetsItsOwnChallenge() {
        LoginResult.MfaRequired first = login();
        String firstCode = codes.lastCode("alice");
        LoginResult.MfaRequired second = login();

        assertNotEquals(first.challengeToken(), second.challengeToken());
        assertDoesNotThrow(() -> complete(second, codes.lastCode("alice")));
        assertDoesNotThrow(() -> complete(first, firstCode));
    }

    // ---- completeMfa ----

    @Test
    void theDeliveredCodeOpensASession() {
        LoginResult.MfaRequired challenge = login();

        assertEquals("alice", service.verify(
                complete(challenge, codes.lastCode("alice")).accessToken().value()).username());
    }

    @Test
    void aWrongCodeIsReportedAndTheRightOneStillWorks() {
        LoginResult.MfaRequired challenge = login();
        String code = codes.lastCode("alice");

        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(challenge, differentFrom(code)));
        assertEquals("loginFailed:alice:MFA_INVALID_CODE", lastEvent());

        assertDoesNotThrow(() -> complete(challenge, code));
        assertEquals("loginSucceeded:alice", lastEvent());
    }

    @Test
    void anUnknownChallengeIsRejected() {
        login();

        assertFailure(AuthFailure.MFA_INVALID_CODE,
                () -> service.completeMfa(new MfaVerifyRequest("unknown", codes.lastCode("alice"))));
    }

    @Test
    void aChallengeWorksOnlyOnce() {
        LoginResult.MfaRequired challenge = login();
        String code = codes.lastCode("alice");
        complete(challenge, code);

        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(challenge, code));
    }

    @Test
    void aChallengeExpiresAndTheExpiryIsReported() {
        LoginResult.MfaRequired challenge = login();

        clock.set(challenge.expiresAt());

        assertFailure(AuthFailure.MFA_CHALLENGE_EXPIRED, () -> complete(challenge, codes.lastCode("alice")));
        assertEquals("loginFailed:alice:MFA_CHALLENGE_EXPIRED", lastEvent());
    }

    @Test
    void aChallengeWorksUntilJustBeforeItExpires() {
        LoginResult.MfaRequired challenge = login();

        clock.set(challenge.expiresAt().minusMillis(1));

        assertDoesNotThrow(() -> complete(challenge, codes.lastCode("alice")));
    }

    @Test
    void completeRejectsMissingInput() {
        LoginResult.MfaRequired challenge = login();

        assertFailure(AuthFailure.INVALID_INPUT, () -> service.completeMfa(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.completeMfa(new MfaVerifyRequest(" ", "123456")));
        assertFailure(AuthFailure.INVALID_INPUT, () -> complete(challenge, null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> complete(challenge, " "));
    }

    // ---- resendMfa ----

    @Test
    void resendReplacesTheCodeOfTheSameChallenge() {
        LoginResult.MfaRequired challenge = login();
        String oldCode = codes.lastCode("alice");

        LoginResult.MfaRequired renewed;
        do { // codes are random: a new one equals the old one once in a million times
            renewed = service.resendMfa(challenge.challengeToken());
        } while (codes.lastCode("alice").equals(oldCode));

        assertEquals(challenge.challengeToken(), renewed.challengeToken());
        assertEquals("mfaCodeResent:alice", lastEvent());
        LoginResult.MfaRequired current = renewed;
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> complete(current, oldCode));
        assertDoesNotThrow(() -> complete(current, codes.lastCode("alice")));
    }

    @Test
    void resendAlsoWorksForAnExpiredChallenge() {
        LoginResult.MfaRequired challenge = login();
        clock.set(challenge.expiresAt());

        LoginResult.MfaRequired renewed = service.resendMfa(challenge.challengeToken());

        assertTrue(renewed.expiresAt().isAfter(clock.instant()));
        assertDoesNotThrow(() -> complete(renewed, codes.lastCode("alice")));
    }

    @Test
    void resendRejectsMissingUnknownAndUsedChallenges() {
        LoginResult.MfaRequired challenge = login();
        complete(challenge, codes.lastCode("alice"));

        assertFailure(AuthFailure.INVALID_INPUT, () -> service.resendMfa(null));
        assertFailure(AuthFailure.INVALID_INPUT, () -> service.resendMfa(" "));
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> service.resendMfa("unknown"));
        assertFailure(AuthFailure.MFA_INVALID_CODE, () -> service.resendMfa(challenge.challengeToken()));
    }

    // ---- helpers ----

    private LoginResult.MfaRequired login() {
        return assertInstanceOf(LoginResult.MfaRequired.class,
                service.login(new LoginRequest("alice", PASSWORD, CTX)));
    }

    private com.saps.auth.api.AuthSession complete(LoginResult.MfaRequired challenge, String code) {
        return service.completeMfa(new MfaVerifyRequest(challenge.challengeToken(), code));
    }

    private String lastEvent() {
        var all = events.events();
        return all.get(all.size() - 1);
    }

    private static String differentFrom(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }

    private static void assertFailure(AuthFailure expected, Executable action) {
        assertEquals(expected, assertThrows(AuthException.class, action).failure());
    }
}
