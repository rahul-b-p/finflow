package com.finflow.modules.auth.dto.response;

public class RequiredEnrollmentResponse implements LoginResponse {

    private String status = "MFA_ENROLLMENT_REQUIRED";
    private String enrollmentToken;
    private int expiresIn;

    public RequiredEnrollmentResponse() {
    }

    public RequiredEnrollmentResponse(String enrollmentToken, int expiresIn) {
        this.status = "MFA_ENROLLMENT_REQUIRED";
        this.enrollmentToken = enrollmentToken;
        this.expiresIn = expiresIn;
    }

    @Override
    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getEnrollmentToken() {
        return enrollmentToken;
    }

    public void setEnrollmentToken(String enrollmentToken) {
        this.enrollmentToken = enrollmentToken;
    }

    public int getExpiresIn() {
        return expiresIn;
    }

    public void setExpiresIn(int expiresIn) {
        this.expiresIn = expiresIn;
    }
}
