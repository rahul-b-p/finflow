package com.finflow.modules.auth.entity;

import com.finflow.core.audit.AuditInterceptor;
import com.finflow.core.audit.Auditable;
import com.finflow.core.audit.AuditableEntity;
import com.finflow.core.crypto.AesGcmCryptoConverter;
import jakarta.persistence.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "federated_identities", uniqueConstraints = @UniqueConstraint(
        name = "uk_federated_provider_sub", columnNames = {"provider", "provider_subject_id"}))
@Auditable(tableName = "federated_identities")
@EntityListeners(AuditInterceptor.class)
public class FederatedIdentity implements AuditableEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @Column(nullable = false, length = 50, updatable = false)
    private String provider;

    @Column(name = "provider_subject_id", nullable = false, length = 255, updatable = false)
    private String providerSubjectId;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(length = 500)
    private String email;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected FederatedIdentity() {}

    public FederatedIdentity(UUID userId, String provider, String providerSubjectId, String email) {
        this.userId = userId;
        this.provider = provider;
        this.providerSubjectId = providerSubjectId;
        this.email = email;
    }

    @Override
    public UUID getId() { return id; }

    public UUID getUserId() { return userId; }

    public String getProviderSubjectId() { return providerSubjectId; }
}
