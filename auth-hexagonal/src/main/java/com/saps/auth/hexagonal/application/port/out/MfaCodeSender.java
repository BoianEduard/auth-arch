package com.saps.auth.hexagonal.application.port.out;

/** Outbound port: delivers a one-time code to a user (SMS, e-mail, an authenticator, a test double). */
public interface MfaCodeSender {

    void send(String username, String code);
}
