package com.finflow.core.audit;

import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.core.security.UserPrincipal;
import com.finflow.modules.foundation.entity.User;
import org.hibernate.event.spi.PostDeleteEvent;
import org.hibernate.event.spi.PostInsertEvent;
import org.hibernate.event.spi.PostUpdateEvent;
import org.hibernate.persister.entity.EntityPersister;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AuditInterceptorTest {

    private final EntityAuditService auditService = mock(EntityAuditService.class);
    private final EntityPersister persister = mock(EntityPersister.class);
    private final UUID key = UUID.randomUUID();
    private final AuditInterceptor interceptor = new AuditInterceptor(provider(auditService), new EntityDiffGenerator());

    @BeforeEach
    void setUp() {
        doReturn(User.class).when(persister).getMappedClass();
    }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
        MDC.remove("actor");
    }

    @Test
    void capturesActualChangesBeforeMaskingAndIgnoresUnlistedFieldsAndMdcActor() {
        var actor = UUID.randomUUID();
        var principal = new UserPrincipal(actor, "actor@example.test", "session", List.of());
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));
        MDC.put("actor", "forged");
        when(persister.getPropertyNames()).thenReturn(new String[]{"status", "id", "email", "firstName", "roles", "updatedAt"});
        var before = new Object[]{"ACTIVE", key, "old@example.test", "same name", List.of("END_USER"), "old timestamp"};
        var after = new Object[]{"SUSPENDED", key, "new@example.test", "same name", List.of("ADMIN"), "new timestamp"};

        interceptor.onPostUpdate(new PostUpdateEvent(new User(), key, after, before, null, persister, null));

        verify(auditService).appendRevision(RevisionTarget.USERS, key.toString(), "UPDATE",
                Map.of("status", Map.of("old", "ACTIVE", "new", "SUSPENDED"),
                        "email", Map.of("old", "[PII_MASKED]", "new", "[PII_MASKED]")), actor);
    }

    @Test
    void capturesDeleteFromPreviousStateNotTheCurrentEntityAndIgnoresUnrecognizedPrincipal() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("actor@example.test", null, List.of()));
        when(persister.getPropertyNames()).thenReturn(new String[]{"status"});
        var user = new User();
        user.setStatus("SUSPENDED");
        interceptor.onPostDelete(new PostDeleteEvent(user, key, new Object[]{"ACTIVE"}, persister, null));

        verify(auditService).appendRevision(RevisionTarget.USERS, key.toString(), "DELETE",
                Map.of("status", change("ACTIVE", null)), null);
    }

    @Test
    void doesNotWriteARevisionForUnchangedAllowlistedValues() {
        when(persister.getPropertyNames()).thenReturn(new String[]{"phone", "updatedAt"});
        interceptor.onPostUpdate(new PostUpdateEvent(new User(), key, new Object[]{null, "later"},
                new Object[]{null, "earlier"}, null, persister, null));
        verifyNoInteractions(auditService);
    }

    @Test
    void rejectsMissingPreviousStateInsteadOfRecordingAFalseInsertSnapshot() {
        var event = new PostUpdateEvent(new User(), key, new Object[]{"ACTIVE"}, null, null, persister, null);
        assertThatThrownBy(() -> interceptor.onPostUpdate(event)).hasMessage("Missing audit mutation state");
        verifyNoInteractions(auditService);
    }

    @Test
    void propagatesMandatoryAppendFailure() {
        when(persister.getPropertyNames()).thenReturn(new String[]{"passwordHash", "phone", "status"});
        var diff = Map.<String, Object>of("passwordHash", change(null, "[PASSWORD_MASKED]"), "status", change(null, "[MASKED]"));
        var failure = new IllegalStateException("audit write failed");
        doThrow(failure).when(auditService).appendRevision(RevisionTarget.USERS, key.toString(), "INSERT", diff, null);
        var event = new PostInsertEvent(new User(), key, new Object[]{"private hash", null, "private text"}, persister, null);
        assertThatThrownBy(() -> interceptor.onPostInsert(event)).isSameAs(failure);
    }

    private static Map<String, Object> change(Object oldValue, Object newValue) {
        Map<String, Object> result = new java.util.HashMap<>();
        result.put("old", oldValue);
        result.put("new", newValue);
        return result;
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<EntityAuditService> provider(EntityAuditService auditService) {
        var provider = mock(ObjectProvider.class);
        when(provider.getObject()).thenReturn(auditService);
        return provider;
    }
}
