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
@Table(name = "user_totp_credentials")
@Auditable(tableName = "user_totp_credentials")
@EntityListeners(AuditInterceptor.class)
public class UserTotpCredential implements AuditableEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "user_id", nullable = false, unique = true)
    private UUID userId;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(name = "secret", nullable = false, length = 500)
    private String secret;

    @Column(name = "confirmed_at")
    private Instant confirmedAt;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public UserTotpCredential() {
    }

    public UserTotpCredential(UUID userId, String secret) {
        this.userId = userId;
        this.secret = secret;
    }

    @Override
    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public UUID getUserId() {
        return userId;
    }

    public void setUserId(UUID userId) {
        this.userId = userId;
    }

    public String getSecret() {
        return secret;
    }

    public void setSecret(String secret) {
        this.secret = secret;
    }

    public Instant getConfirmedAt() {
        return confirmedAt;
    }

    public void setConfirmedAt(Instant confirmedAt) {
        this.confirmedAt = confirmedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
