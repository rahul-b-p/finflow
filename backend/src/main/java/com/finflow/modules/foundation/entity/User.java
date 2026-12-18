package com.finflow.modules.foundation.entity;

import com.finflow.core.audit.Auditable;
import com.finflow.core.audit.AuditableEntity;
import com.finflow.core.crypto.AesGcmCryptoConverter;
import com.finflow.modules.foundation.service.EmailLookupKey;
import jakarta.persistence.Column;
import jakarta.persistence.Convert;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "users")
@Auditable(tableName = "users")
public class User implements AuditableEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(name = "email", length = 500, nullable = false, unique = true)
    private String email;

    @Column(name = "email_lookup_hash", length = 64, nullable = false, unique = true)
    private String emailLookupHash;

    @Column(name = "management_revision", nullable = false)
    private long managementRevision = 1L;

    @Column(name = "auth_generation", nullable = false)
    private long authGeneration = 1L;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(name = "first_name", nullable = false)
    private String firstName;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(name = "last_name", nullable = false)
    private String lastName;

    @Convert(converter = AesGcmCryptoConverter.class)
    @Column(name = "phone")
    private String phone;

    @Column(name = "status", length = 30, nullable = false)
    private String status = "ACTIVE";

    @Column(name = "must_change_password", nullable = false)
    private boolean mustChangePassword = false;

    @Column(name = "two_factor_enabled", nullable = false)
    private boolean twoFactorEnabled = false;

    @Column(name = "failed_login_attempts", nullable = false)
    private int failedLoginAttempts = 0;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
        name = "user_roles",
        joinColumns = @JoinColumn(name = "user_id"),
        inverseJoinColumns = @JoinColumn(name = "role_name")
    )
    private Set<Role> roles = new HashSet<>();

    public User() {
    }

    @PrePersist
    protected void onCreate() {
        syncEmailLookupHash();
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
        if (this.updatedAt == null) {
            this.updatedAt = Instant.now();
        }
    }

    @PreUpdate
    protected void onUpdate() {
        syncEmailLookupHash();
        this.updatedAt = Instant.now();
    }

    private void syncEmailLookupHash() {
        if (this.email != null && !this.email.isBlank()) {
            this.emailLookupHash = EmailLookupKey.hash(this.email);
        }
    }

    @Override
    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
        this.emailLookupHash = email == null || email.isBlank() ? null : EmailLookupKey.hash(email);
    }

    public String getEmailLookupHash() {
        return emailLookupHash;
    }

    public void setEmailLookupHash(String emailLookupHash) {
        this.emailLookupHash = emailLookupHash;
    }

    public long getManagementRevision() {
        return managementRevision;
    }

    public void setManagementRevision(long managementRevision) {
        this.managementRevision = managementRevision;
    }

    public long getAuthGeneration() {
        return authGeneration;
    }

    public void setAuthGeneration(long authGeneration) {
        this.authGeneration = authGeneration;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public String getFirstName() {
        return firstName;
    }

    public void setFirstName(String firstName) {
        this.firstName = firstName;
    }

    public String getLastName() {
        return lastName;
    }

    public void setLastName(String lastName) {
        this.lastName = lastName;
    }

    public String getPhone() {
        return phone;
    }

    public void setPhone(String phone) {
        this.phone = phone;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public boolean isMustChangePassword() {
        return mustChangePassword;
    }

    public void setMustChangePassword(boolean mustChangePassword) {
        this.mustChangePassword = mustChangePassword;
    }

    public boolean isTwoFactorEnabled() {
        return twoFactorEnabled;
    }

    public void setTwoFactorEnabled(boolean twoFactorEnabled) {
        this.twoFactorEnabled = twoFactorEnabled;
    }

    public int getFailedLoginAttempts() {
        return failedLoginAttempts;
    }

    public void setFailedLoginAttempts(int failedLoginAttempts) {
        this.failedLoginAttempts = failedLoginAttempts;
    }

    public Instant getLastLoginAt() {
        return lastLoginAt;
    }

    public void setLastLoginAt(Instant lastLoginAt) {
        this.lastLoginAt = lastLoginAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }

    public Set<Role> getRoles() {
        return roles;
    }

    public void setRoles(Set<Role> roles) {
        this.roles = roles;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        User user = (User) o;
        return Objects.equals(id, user.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
}
