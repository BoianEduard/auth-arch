package com.saps.auth.benchmarks;

import com.saps.auth.api.AuthFailure;
import com.saps.auth.api.AuthToken;
import com.saps.auth.api.Identity;
import com.saps.auth.support.events.AuthEvent;
import com.saps.auth.support.events.AuthEventPublisher;
import com.saps.auth.support.hashing.PasswordHasher;
import com.saps.auth.support.hashing.Sha256SaltedHasher;
import com.saps.auth.support.token.HmacTokenService;
import com.saps.auth.support.token.TokenService;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Parts of an operation, called directly, to explain the results of
 * {@link AuthBenchmark}: the token and password work, which is the same in every
 * variant, and one event, which the god class does not publish.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(value = 10, jvmArgs = {"-Xms2g", "-Xmx2g", "-XX:+AlwaysPreTouch"})
@Warmup(iterations = 4, time = 1)
@Measurement(iterations = 5, time = 1)
public class PartsBenchmark {

    private static final int USERS = 1_000;
    private static final String PASSWORD = "correct-horse";
    private static final Clock CLOCK = Clock.systemUTC();

    private final PasswordHasher hasher = new Sha256SaltedHasher();
    private final TokenService tokens = new HmacTokenService(
            "dev-secret-change-me".getBytes(StandardCharsets.UTF_8),
            Duration.ofMinutes(15), CLOCK);
    private final AuthEventPublisher events = Variant.events();
    private final String[] usernames = new String[USERS];
    private final String[] accessTokens = new String[USERS];
    private final String[] passwordHashes = new String[USERS];
    private int user;

    @Setup
    public void prepare() {
        for (int i = 0; i < USERS; i++) {
            usernames[i] = "user-" + i;
            accessTokens[i] = tokens.issue(usernames[i]).value();
            passwordHashes[i] = hasher.hash(PASSWORD);
        }
    }

    /** Part of verify. */
    @Benchmark
    public Identity checkToken() {
        return tokens.verify(accessTokens[nextUser()]);
    }

    /** Part of refresh and login. */
    @Benchmark
    public AuthToken issueToken() {
        return tokens.issue(usernames[nextUser()]);
    }

    /** Part of login, with the right or the wrong password. */
    @Benchmark
    public boolean checkPassword() {
        return hasher.verify(PASSWORD, passwordHashes[nextUser()]);
    }

    /** What a failed login adds in the variants that publish events. */
    @Benchmark
    public void publishEvent() {
        events.publish(new AuthEvent.LoginFailed(
                usernames[nextUser()], AuthFailure.INVALID_CREDENTIALS, CLOCK.instant()));
    }

    private int nextUser() {
        user++;
        if (user == USERS) {
            user = 0;
        }
        return user;
    }
}
