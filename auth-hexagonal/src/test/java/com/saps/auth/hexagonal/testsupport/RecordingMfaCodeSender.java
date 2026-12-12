package com.saps.auth.hexagonal.testsupport;

import com.saps.auth.hexagonal.application.port.out.MfaCodeSender;

import java.util.HashMap;
import java.util.Map;

/** Remembers the last code sent to each user and how many codes were sent in total. */
public final class RecordingMfaCodeSender implements MfaCodeSender {

    private final Map<String, String> lastCodes = new HashMap<>();
    private int sentCount;

    @Override
    public void send(String username, String code) {
        lastCodes.put(username, code);
        sentCount++;
    }

    public String lastCode(String username) {
        return lastCodes.get(username);
    }

    public int sentCount() {
        return sentCount;
    }
}
