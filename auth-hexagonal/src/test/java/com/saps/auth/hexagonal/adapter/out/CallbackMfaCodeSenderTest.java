package com.saps.auth.hexagonal.adapter.out;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CallbackMfaCodeSenderTest {

    @Test
    void passesTheUsernameAndTheCodeToTheCallback() {
        List<String> delivered = new ArrayList<>();
        CallbackMfaCodeSender sender = new CallbackMfaCodeSender((user, code) -> delivered.add(user + ":" + code));

        sender.send("alice", "123456");

        assertEquals(List.of("alice:123456"), delivered);
    }
}
