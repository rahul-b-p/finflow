package com.finflow.core.audit;

import com.finflow.core.audit.EntityAuditService.RevisionTarget;
import com.finflow.core.security.UserPrincipal;
import org.hibernate.boot.Metadata;
import org.hibernate.boot.spi.BootstrapContext;
import org.hibernate.engine.spi.SessionFactoryImplementor;
import org.hibernate.event.service.spi.EventListenerRegistry;
import org.hibernate.event.spi.EventType;
import org.hibernate.event.spi.PostDeleteEvent;
import org.hibernate.event.spi.PostDeleteEventListener;
import org.hibernate.event.spi.PostInsertEvent;
import org.hibernate.event.spi.PostInsertEventListener;
import org.hibernate.event.spi.PostUpdateEvent;
import org.hibernate.event.spi.PostUpdateEventListener;
import org.hibernate.integrator.spi.Integrator;
import org.hibernate.jpa.boot.spi.IntegratorProvider;
import org.hibernate.persister.entity.EntityPersister;
import org.hibernate.service.spi.SessionFactoryServiceRegistry;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.orm.jpa.HibernatePropertiesCustomizer;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class AuditInterceptor implements HibernatePropertiesCustomizer, Integrator,
        PostInsertEventListener, PostUpdateEventListener, PostDeleteEventListener {

    private final ObjectProvider<EntityAuditService> auditService;
    private final EntityDiffGenerator diffGenerator;

    public AuditInterceptor(ObjectProvider<EntityAuditService> auditService, EntityDiffGenerator diffGenerator) {
        this.auditService = auditService;
        this.diffGenerator = diffGenerator;
    }

    @Override
    public void customize(Map<String, Object> properties) {
        properties.put("hibernate.integrator_provider", (IntegratorProvider) () -> List.of(this));
    }

    @Override
    public void integrate(Metadata metadata, BootstrapContext bootstrapContext, SessionFactoryImplementor factory) {
        var listeners = factory.getServiceRegistry().getService(EventListenerRegistry.class);
        listeners.appendListeners(EventType.POST_INSERT, this);
        listeners.appendListeners(EventType.POST_UPDATE, this);
        listeners.appendListeners(EventType.POST_DELETE, this);
    }

    @Override
    public void disintegrate(SessionFactoryImplementor factory, SessionFactoryServiceRegistry registry) {
        // The listener registry belongs to the session factory.
    }

    @Override
    public boolean requiresPostCommitHandling(EntityPersister persister) {
        return false;
    }

    @Override
    public void onPostInsert(PostInsertEvent event) {
        capture(event.getPersister(), event.getId(), "INSERT", null, event.getState());
    }

    @Override
    public void onPostUpdate(PostUpdateEvent event) {
        capture(event.getPersister(), event.getId(), "UPDATE", event.getOldState(), event.getState());
    }

    @Override
    public void onPostDelete(PostDeleteEvent event) {
        capture(event.getPersister(), event.getId(), "DELETE", event.getDeletedState(), null);
    }

    private void capture(EntityPersister persister, Object id, String operation, Object[] before, Object[] after) {
        var annotation = persister.getMappedClass().getAnnotation(Auditable.class);
        if (annotation == null) {
            return;
        }
        var target = RevisionTarget.forEntityTable(annotation.tableName());
        if (!(id instanceof UUID key) || (before == null && !"INSERT".equals(operation))
                || (after == null && !"DELETE".equals(operation))) {
            throw new IllegalStateException("Missing audit mutation state");
        }
        var diff = diffGenerator.changes(target, persister.getPropertyNames(), before, after);
        if (diff.isEmpty() && "UPDATE".equals(operation)) {
            return;
        }
        // Resolve the Spring proxy lazily: Hibernate constructs its session factory before the writer is needed.
        auditService.getObject().appendRevision(target, key.toString(), operation, diff, currentActor());
    }

    private static UUID currentActor() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof UserPrincipal principal ? principal.getUserId() : null;
    }
}
