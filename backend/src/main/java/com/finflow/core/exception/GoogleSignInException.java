package com.finflow.core.exception;

import org.springframework.http.HttpStatus;

public final class GoogleSignInException extends BaseException {
    private GoogleSignInException(String message, HttpStatus status, String code) {
        super(message, status, code);
    }

    public static GoogleSignInException unavailable() {
        return new GoogleSignInException("Google sign-in is unavailable", HttpStatus.SERVICE_UNAVAILABLE,
                "GOOGLE_SIGN_IN_UNAVAILABLE");
    }

    public static GoogleSignInException invalidAttempt() {
        return new GoogleSignInException("Invalid or expired Google sign-in attempt", HttpStatus.BAD_REQUEST,
                "INVALID_GOOGLE_ATTEMPT");
    }

    public static GoogleSignInException invalidProof() {
        return new GoogleSignInException("Google sign-in proof could not be verified", HttpStatus.BAD_REQUEST,
                "INVALID_GOOGLE_PROOF");
    }

    public static GoogleSignInException unverifiedEmail() {
        return new GoogleSignInException("Google email is not verified", HttpStatus.BAD_REQUEST,
                "UNVERIFIED_FEDERATED_EMAIL");
    }

    public static GoogleSignInException linkDenied() {
        return new GoogleSignInException("Google sign-in cannot link this account", HttpStatus.BAD_REQUEST,
                "FEDERATED_LINK_DENIED");
    }
}
