package com.finflow.modules.auth.repository;

import com.finflow.modules.auth.entity.FederatedIdentity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface FederatedIdentityRepository extends JpaRepository<FederatedIdentity, UUID> {
    Optional<FederatedIdentity> findByProviderAndProviderSubjectId(String provider, String providerSubjectId);
}
