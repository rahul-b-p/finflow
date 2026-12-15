package com.finflow.modules.rbac;

import com.finflow.core.audit.EntityAuditService;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.core.crypto.CryptoUtils;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

class RbacAuditWriterTest {

    private static final UUID ACTOR = UUID.randomUUID();
    private static final String ACCOUNT = UUID.randomUUID().toString();
    private static final String KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private final EntityAuditService audit = mock(EntityAuditService.class);
    private final RbacAuditWriter writer = new RbacAuditWriter(audit, KEY);

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
        MDC.remove("clientIp");
    }

    @Test
    void activationPreservesLegacyDiffShapeAndOmitsPrivateFields() {
        writer.record("users", ACCOUNT, "UPDATE",
                Map.of("status", "PENDING_APPROVAL", "email", "member@example.test"),
                Map.of("status", "ACTIVE", "password_hash", "secret"), ACTOR);

        ArgumentCaptor<String> actor = ArgumentCaptor.forClass(String.class);
        verify(audit).appendRevision(eq(RevisionTarget.USERS), eq(ACCOUNT), eq("UPDATE"),
                eq(Map.of("status", Map.of("old", "PENDING_APPROVAL", "new", "ACTIVE"))), actor.capture(), isNull());
        assertThat(actor.getValue()).isNotEqualTo(ACTOR.toString());
        assertThat(CryptoUtils.decrypt(actor.getValue())).isEqualTo(ACTOR.toString());
    }

    @Test
    void roleChangeProtectsServletOriginAndIgnoresHeaderAndMdc() {
        recordRoleChange("2001:db8::1", "192.0.2.1");
        recordRoleChange("2001:0db8:0:0:0:0:0:1", "192.0.2.2");
        recordRoleChange("2001:db8::2", "192.0.2.1");

        ArgumentCaptor<String> origin = ArgumentCaptor.forClass(String.class);
        verify(audit, times(3)).appendRevision(eq(RevisionTarget.USER_ROLES), eq(ACCOUNT), eq("UPDATE"),
                eq(Map.of("before", Map.of("role_name", "END_USER"), "after", Map.of("role_name", "ADMIN"))),
                anyString(), origin.capture());
        var tokens = origin.getAllValues();
        assertThat(tokens.get(0)).matches("[A-Za-z0-9_-]{43}").isEqualTo(tokens.get(1)).isNotEqualTo(tokens.get(2));
    }

    @Test
    void rejectsUnexpectedValuesInAllowedFieldsWithoutEchoingThem() {
        assertThatThrownBy(() -> writer.record("user_roles", ACCOUNT, "INSERT", null,
                Map.of("role_name", "member@example.test"), ACTOR))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Invalid RBAC audit field value");
        verifyNoInteractions(audit);
    }

    @Test
    void appendFailureIsNotSwallowed() {
        Map<String, Object> diff = Map.of("before", Map.of("role_name", "ADMIN"));
        var failure = new IllegalStateException("audit write failed");
        doThrow(failure).when(audit).appendRevision(eq(RevisionTarget.USER_ROLES), eq(ACCOUNT), eq("DELETE"),
                eq(diff), anyString(), isNull());

        assertThatThrownBy(() -> writer.record("user_roles", ACCOUNT, "DELETE",
                Map.of("role_name", "ADMIN"), null, ACTOR)).isSameAs(failure);
    }

    private void recordRoleChange(String remoteAddress, String forwardedAddress) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(remoteAddress);
        request.addHeader("X-Forwarded-For", forwardedAddress);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        MDC.put("clientIp", forwardedAddress);
        writer.record("user_roles", ACCOUNT, "UPDATE", Map.of("role_name", "END_USER", "user_id", ACCOUNT),
                Map.of("role_name", "ADMIN", "user_id", ACCOUNT), ACTOR);
    }
}
