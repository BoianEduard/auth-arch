package com.saps.auth.hexagonal.application.port.out;

/** Outbound port: how passwords are hashed and checked. */
public interface PasswordHashing {

    String hash(String password);

    boolean verify(String password, String storedHash);
}
