package com.finflow.modules.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record OAuth2CallbackRequest(
        @NotBlank @Size(max = 4096) String code,
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{43}") String state) {
    @Override
    public String toString() { return "OAuth2CallbackRequest[redacted]"; }
}
