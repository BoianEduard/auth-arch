package com.saps.auth.benchmarks;

import com.saps.auth.api.AuthException;
import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthService;
import com.saps.auth.api.AuthSession;
import com.saps.auth.api.Identity;
import com.saps.auth.api.LoginRequest;
import com.saps.auth.api.LoginResult;
import com.saps.auth.api.MfaCapableAuthService;
import com.saps.auth.api.MfaVerifyRequest;
import com.saps.auth.api.RefreshToken;
import com.saps.auth.api.RegisterRequest;
import com.saps.auth.api.RequestContext;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.ThreadParams;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * The same four operations on every variant. Each fork runs a single variant,
 * so the JIT compiler never sees two implementations of {@link AuthService}.
 *
 * <p>Sessions and revoked tokens are never removed by the services, so a long
 * run would measure maps that keep growing. The service is therefore rebuilt
 * before every iteration.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(value = 1, jvmArgs = {"-Xms2g", "-Xmx2g", "-XX:+AlwaysPreTouch"})
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 1)
public class AuthBenchmark {

    private static final int USERS = 1_000;
    private static final String PASSWORD = "correct-horse";
    private static final RequestContext CONTEXT = new RequestContext("127.0.0.1");

    @Param
    private Variant variant;

    private final String[] usernames = new String[USERS];
    private final String[] accessTokens = new String[USERS];
    private Map<String, String> mfaCodes;
    private AuthService auth;

    @Setup(Level.Iteration)
    public void createServiceWithUsers() {
        mfaCodes = new ConcurrentHashMap<>();
        auth = variant.create(mfaCodes::put);
        for (int i = 0; i < USERS; i++) {
            usernames[i] = "user-" + i;
            auth.register(new RegisterRequest(usernames[i], PASSWORD));
            accessTokens[i] = openSession(usernames[i]).accessToken().value();
        }
    }

    /** One client per thread. Clients work with different users, like real ones. */
    @State(Scope.Thread)
    public static class Client {

        private int step;
        private int user;
        private RefreshToken refreshToken;

        @Setup(Level.Iteration)
        public void openOwnSession(AuthBenchmark benchmark, ThreadParams thread) {
            step = thread.getThreadCount();
            user = thread.getThreadIndex();
            refreshToken = benchmark.openSession(benchmark.usernames[user]).refreshToken();
        }

        private int nextUser() {
            user += step;
            if (user >= USERS) {
                user -= USERS;
            }
            return user;
        }
    }

    /** Checks an access token: signature, expiry, revocation. No hashing. */
    @Benchmark
    public Identity verify(Client client) {
        return auth.verify(accessTokens[client.nextUser()]);
    }

    /** Exchanges a refresh token for a new session. No hashing. */
    @Benchmark
    public AuthSession refresh(Client client) {
        AuthSession session = auth.refresh(client.refreshToken);
        client.refreshToken = session.refreshToken();
        return session;
    }

    /** From credentials to a session, including the MFA step if the variant has one. */
    @Benchmark
    public AuthSession login(Client client) {
        return openSession(usernames[client.nextUser()]);
    }

    /** A login rejected because of the password: lookup, hash check, error. */
    @Benchmark
    public AuthFailure loginWrongPassword(Client client) {
        try {
            auth.login(new LoginRequest(usernames[client.nextUser()], "wrong-password", CONTEXT));
            throw new IllegalStateException("the wrong password was accepted");
        } catch (AuthException e) {
            return e.failure();
        }
    }

    private AuthSession openSession(String username) {
        LoginResult result = auth.login(new LoginRequest(username, PASSWORD, CONTEXT));
        if (result instanceof LoginResult.MfaRequired challenge) {
            return ((MfaCapableAuthService) auth).completeMfa(
                    new MfaVerifyRequest(challenge.challengeToken(), mfaCodes.get(username)));
        }
        return ((LoginResult.Authenticated) result).session();
    }
}
