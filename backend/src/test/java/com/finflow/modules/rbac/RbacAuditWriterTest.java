package com.finflow.modules.rbac;

import com.finflow.core.audit.EntityAuditService;
import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.modules.rbac.audit.RbacAuditWriter;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

class RbacAuditWriterTest {

    private static final UUID ACTOR = UUID.randomUUID();
    private static final String ACCOUNT = UUID.randomUUID().toString();
    private final EntityAuditService audit = mock(EntityAuditService.class);
    private final RbacAuditWriter writer = new RbacAuditWriter(audit);

    @Test
    void activationPreservesLegacyDiffShapeAndOmitsPrivateFields() {
        writer.record("users", ACCOUNT, "UPDATE",
                Map.of("status", "PENDING_APPROVAL", "email", "member@example.test"),
                Map.of("status", "ACTIVE", "password_hash", "secret"), ACTOR);

        verify(audit).appendRevision(RevisionTarget.USERS, ACCOUNT, "UPDATE",
                Map.of("status", Map.of("old", "PENDING_APPROVAL", "new", "ACTIVE")), ACTOR);
    }

    @Test
    void forwardsOnlyChangedRoleWithTheAuthorizedActor() {
        writer.record("user_roles", ACCOUNT, "UPDATE", Map.of("role_name", "END_USER", "user_id", ACCOUNT),
                Map.of("role_name", "ADMIN", "user_id", ACCOUNT), ACTOR);
        verify(audit).appendRevision(RevisionTarget.USER_ROLES, ACCOUNT, "UPDATE",
                Map.of("before", Map.of("role_name", "END_USER"), "after", Map.of("role_name", "ADMIN")), ACTOR);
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
                eq(diff), eq(ACTOR));

        assertThatThrownBy(() -> writer.record("user_roles", ACCOUNT, "DELETE",
                Map.of("role_name", "ADMIN"), null, ACTOR)).isSameAs(failure);
    }

}
