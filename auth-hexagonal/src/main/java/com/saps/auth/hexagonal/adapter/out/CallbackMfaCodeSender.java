package com.saps.auth.hexagonal.adapter.out;

import com.saps.auth.hexagonal.application.port.out.MfaCodeSender;

import java.util.function.BiConsumer;

/** Hands the code to a callback (username, code): a console, a test, a benchmark, or a real gateway. */
public final class CallbackMfaCodeSender implements MfaCodeSender {

    private final BiConsumer<String, String> delivery;

    public CallbackMfaCodeSender(BiConsumer<String, String> delivery) {
        this.delivery = delivery;
    }

    @Override
    public void send(String username, String code) {
        delivery.accept(username, code);
    }
}
