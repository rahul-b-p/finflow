# Implementation Plan: Module 2 — Authentication

**Branch**: `002-authentication` | **Date**: 2026-10-12 | **Spec**: [specs/002-authentication/spec.md](file:///home/user/Documents/java-projects/finflow/specs/002-authentication/spec.md)

**Input**: Feature specification from `/specs/002-authentication/spec.md`

## Summary

Module 2 delivers the complete identity lifecycle, multi-factor authentication, and secure session management foundation for FinFlow. Key capabilities include:
- **User Self-Registration with Approval Hold**: New registrations capture encrypted PII and BCrypt-hashed credentials, entering `PENDING_APPROVAL` status by default.
- **Session Issuance & Ephemeral ID Obfuscation**: Authenticated users receive a 15-minute JWT access token and 7-day refresh token in Redis. All database UUIDs are wrapped in session-scoped AES-GCM encrypted tokens before serialization. Corrupted ID decryption attempts trigger HTTP 449; three consecutive failures terminate the session.
- **RFC 6238 TOTP Two-Factor Authentication**: Generates 160-bit Base32 secrets (encrypted at rest), provides standard QR pairing URIs, and enforces a 5-minute login MFA challenge exchange with replay prevention.
- **Google OAuth2 Federated Authentication**: Authorization code flow with email verification check, automated account linking, or pending user onboarding.
- **Token Refresh & Revocation**: Refresh token rotation with a 15-second grace window to absorb concurrent browser calls; instant session revocation on explicit logout.
- **Self-Service Password Recovery**: 15-minute 6-digit numeric OTP in Redis with attempt limits (max 5) and immediate cross-session invalidation upon reset.
- **ACID Shadow Audit**: All identity mutations recorded in `users_aud`, `user_totp_credentials_aud`, and `federated_identities_aud` in the same transaction.

---

## Technical Context

**Language/Version**: Java 17 LTS / Spring Boot 3.3.x (backend); TypeScript / React with Vite (frontend)

**Primary Dependencies**:
- `org.springframework.boot:spring-boot-starter-web`
- `org.springframework.boot:spring-boot-starter-data-jpa`
- `org.springframework.boot:spring-boot-starter-security`
- `org.springframework.boot:spring-boot-starter-data-redis`
- `org.springframework.boot:spring-boot-starter-validation`
- `io.jsonwebtoken:jjwt-api:0.12.5` (`jjwt-impl`, `jjwt-jackson`)
- `org.liquibase:liquibase-core`
- `org.postgresql:postgresql`
- `org.apache.commons:commons-pool2`
- `net.logstash.logback:logstash-logback-encoder`
- `org.springdoc:springdoc-openapi-starter-webmvc-ui`

**Storage**:
- PostgreSQL 15+ (relational user records, TOTP credentials, federated links, and shadow audit tables)
- Redis 7+ (active session registry, refresh token index, 15-second grace window, password reset OTPs, MFA challenge tokens, and rate limits)

**Testing**: JUnit 5, AssertJ, Mockito, Spring Security Test, Testcontainers (PostgreSQL, Redis), `mvn liquibase:update-testing-rollback`; Vitest and React Testing Library for frontend behavior, plus browser-level validation against the backend

**Target Platform**: Linux server / container runtime for the backend; browser for the React SPA

**Project Type**: Modular monolith backend and React SPA
**Performance Goals**: User login and token refresh P95 response time ≤ 200ms; ID obfuscation/decryption overhead ≤ 2ms  
**Constraints**:
- All PII fields (email, names, phone) encrypted at rest using AES-256-GCM (`AesGcmCryptoConverter`).
- Zero database UUIDs exposed over the wire; wrapped in session-scoped AES-GCM tokens.
- Spring Security method-level `@PreAuthorize` with explicit privilege codes (`AUTH:LOGIN`, `AUTH:UPDATE_PROFILE`, etc.).
- Authentication tokens issued only to `ACTIVE` accounts (`PENDING_APPROVAL`, `REJECTED`, `SUSPENDED` denied).
- Every mutating operation writes to corresponding `*_aud` shadow table in the same transaction.
- Every Liquibase changeset must provide an explicit `<rollback>` block.
- Error responses conform to RFC 7807 Problem Details.
- Suppress and mask all passwords, OTPs, TOTP secrets, and JWT tokens from logs.

**Scale/Scope**: Core authentication module serving all 8 monolith modules and frontend clients.

---

## Constitution Check

*GATE: Evaluated before Phase 0 and re-verified post Phase 1 design.*

| Principle / Standard | Status | Validation / Enforcement Mechanism |
|:---|:---|:---|
| **I. Security & Trust: AES-256-GCM PII Encryption** | PASS | `AesGcmCryptoConverter` applied to `email`, `first_name`, `last_name`, `phone`, and `secret`. |
| **I. Security & Trust: PK Obfuscation Foundation** | PASS | Session-bound AES-GCM ID obfuscation filter/converters; wire payload uses `id_...`. |
| **I. Security & Trust: Method-level Security** | PASS | `@PreAuthorize("hasAuthority('MODULE:OPERATION')")` on all authenticated endpoints. |
| **I. Security & Trust: ACTIVE Status Requirement** | PASS | Security filter & auth service verify account status before issuing any session tokens. |
| **I. Security & Trust: 3 Decryption Failure Rule** | PASS | Redis tracks consecutive decryption failures; 3rd failure terminates session and returns HTTP 401. |
| **II. Contract-First API Design** | OPEN | Update `specs/002-authentication/contracts/auth-api.yaml` first and synchronize the backend copy. Generate backend interfaces and the TypeScript client from the same contract; add blocking CI checks for drift and unversioned breaking changes. |
| **III. Audit Everything: Same ACID Transaction** | PASS | `AuditInterceptor` writes to `users_aud`, `user_totp_credentials_aud`, `federated_identities_aud`. |
| **III. Audit Everything: No PII in Audit Logs** | PASS | Diff generator masks sensitive credentials/PII prior to persisting `diff_data` JSONB. |
| **IV. RBAC Enforced at Every Layer** | PASS | Fine-grained privileges encoded into JWT claims and validated at Spring Security method level. |
| **V. Versioned, Rollback-Ready Migrations** | PASS | Liquibase changeset `004-create-auth-module-tables.xml` with complete `<rollback>` blocks. |
| **Tech Standards: Java 17+ & Spring Boot 3.x** | PASS | Java 17, Spring Boot 3.3.4 parent POM. |
| **Tech Standards: React/Vite & TypeScript** | PLANNED | Reuse the [Module 1 scaffold](../001-app-foundation/plan.md) under `frontend/` and verify the TypeScript build and frontend tests in CI. |
| **Tech Standards: Redis for Sessions** | PASS | Redis stores session state, refresh tokens, and OTPs; zero in-memory maps. |
| **Tech Standards: RFC 7807 Error Responses** | PASS | `GlobalExceptionHandler` handles `ProblemDetail` with correlation ID and custom error codes. |

---

## Project Structure

### Documentation (this feature)

```text
specs/002-authentication/
├── spec.md              # Feature specification
├── plan.md              # This implementation plan
├── research.md          # Phase 0 architectural decisions & rationale
├── data-model.md        # Phase 1 database schema, Redis keys, and entity design
├── quickstart.md        # Phase 1 end-to-end validation scenarios & runbook
└── contracts/           # Phase 1 interface specifications
    ├── auth-api.yaml    # OpenAPI 3.1 contracts
    └── session-token.json # JWT claims JSON schema
```

### Source Code Layout (repository root)

```text
backend/
├── pom.xml
├── api/
│   └── openapi/
│       ├── finflow-foundation-api.yaml
│       └── finflow-auth-api.yaml
├── src/
│   ├── main/
│   │   ├── java/com/finflow/
│   │   │   ├── config/
│   │   │   │   ├── SecurityConfig.java            # Updated with JWT Filter and public auth paths
│   │   │   │   └── JwtProperties.java             # JWT secret, expiration, and issuer settings
│   │   │   ├── core/
│   │   │   │   ├── crypto/
│   │   │   │   │   ├── IdObfuscationService.java  # Session-bound AES ID encrypt/decrypt
│   │   │   │   │   └── TotpUtils.java             # RFC 6238 HMAC-SHA1 TOTP implementation
│   │   │   │   ├── exception/
│   │   │   │   │   ├── IdDecryptionException.java # Mapped to HTTP 449 in GlobalExceptionHandler
│   │   │   │   │   ├── AccountNotActiveException.java
│   │   │   │   │   └── InvalidOtpException.java
│   │   │   │   └── security/
│   │   │   │       ├── JwtTokenProvider.java      # Access token generation & claim parsing
│   │   │   │       ├── JwtAuthenticationFilter.java # OncePerRequestFilter extracting Bearer JWT
│   │   │   │       └── UserPrincipal.java         # Spring Security UserDetails representation
│   │   │   └── modules/
│   │   │       ├── foundation/
│   │   │       │   └── ...
│   │   │       └── auth/
│   │   │           ├── controller/
│   │   │           │   ├── AuthController.java    # /api/v1/auth/* endpoints
│   │   │           │   ├── MfaController.java     # /api/v1/auth/mfa/* endpoints
│   │   │           │   └── OAuth2Controller.java  # /api/v1/auth/oauth2/* endpoints
│   │   │           ├── dto/
│   │   │           │   ├── request/               # RegistrationRequest, LoginRequest, etc.
│   │   │           │   └── response/              # AuthSuccessResponse, MfaChallengeResponse, etc.
│   │   │           ├── entity/
│   │   │           │   ├── UserTotpCredential.java
│   │   │           │   └── FederatedIdentity.java
│   │   │           ├── repository/
│   │   │           │   ├── UserTotpCredentialRepository.java
│   │   │           │   └── FederatedIdentityRepository.java
│   │   │           └── service/
│   │   │               ├── AuthService.java       # Registration, login, status validation
│   │   │               ├── SessionService.java    # Redis session registry, refresh, rotation
│   │   │               ├── TotpService.java       # Secret generation, pairing, verification
│   │   │               ├── GoogleOAuth2Service.java # Code exchange, linking, user provisioning
│   │   │               └── PasswordResetService.java # OTP generation, verification, session purge
│   │   └── resources/
│   │       └── db/changelog/
│   │           ├── db.changelog-v1.0.0.xml
│   │           └── v1.0.0/
│   │               └── 004-create-auth-module-tables.xml
│   └── test/
│       └── java/com/finflow/modules/auth/
│           ├── controller/AuthControllerTest.java
│           ├── service/AuthServiceTest.java
│           ├── service/TotpServiceTest.java
│           ├── service/SessionServiceTest.java
│           └── crypto/IdObfuscationServiceTest.java
```

### Frontend layout (auth additions to the Module 1 scaffold)

`fe` is a symlink to `frontend/`. Use `frontend/` for source files and task paths. Only `frontend/README.md` is currently tracked there; the following paths are planned.

```text
frontend/
├── package.json
├── vite.config.ts
└── src/
    ├── App.tsx                         # Auth routes and session provider
    ├── api/
    │   ├── generated/                  # Generated OpenAPI TypeScript client and models
    │   └── apiClient.ts                # Credential handling and bounded refresh/retry
    ├── components/guards/              # Authenticated routes; not an authorization boundary
    ├── context/AuthContext.tsx         # Signed-out, MFA challenge, and signed-in state
    └── pages/auth/                    # Registration, login, Google, MFA, and recovery screens
```

**Structure Decision**: Implement the backend under `com.finflow.modules.auth` with shared ID obfuscation and TOTP utilities under `com.finflow.core`. Implement the browser experience in `frontend/` using the generated client. Backend method security remains authoritative; route guards only control navigation. Keep admin approval and other portal workflows outside this feature's frontend scope.

---

## Frontend work and task-generation handoff

Plan the following work alongside the corresponding backend stories. These are planning milestones, not implementation checkboxes; `/speckit-tasks` should translate them into dependency-ordered tasks and preserve existing completion history.

| Stage | Frontend work | Dependency and acceptance check |
|:---|:---|:---|
| **Setup / Foundation** | Reuse Module 1's React/Vite/TypeScript scaffold, routing, and test tooling. Add a reproducible `generate:api` script and a CI check for generated-client drift. Configure the shared API client and route guards. | Client generation and integration depend on the updated canonical OpenAPI contract. The app must build and type-check, and auth API requests must use generated operations with a same-origin `/api/` base path. |
| **US1 — Registration (P1)** | Build the registration form, contract-based validation, duplicate-email handling, and the pending-approval confirmation screen. | Registration returns `PENDING_APPROVAL`; the UI does not create a signed-in session or show protected pages. |
| **US2 — Login (P1)** | Build password sign-in and session state. Handle non-active accounts and generic credential errors; route authenticated users to a minimal protected landing page. Treat opaque IDs as strings without decoding them. | Verify sign-in for an active test user, denial for a pending user, and that the UI does not receive raw database IDs. US1 and US2 form the frontend MVP. |
| **US3 — TOTP MFA (P2)** | Build enrollment and confirmation, the sign-in code prompt, and cooldown/expired-challenge states. Keep the setup secret and challenge out of URLs, persistent browser storage, and logs. | Requires US2 session state and MFA operations in the contract. A temporary challenge must not unlock protected routes; only verified sign-in may do so. |
| **US4 — Google sign-in (P2)** | Start Google sign-in through the server and handle the callback outcome: signed in, MFA required, pending approval, or denied. Reuse the same MFA prompt as password sign-in. | Requires the server start and callback contracts and the US3 challenge UI. Verify that a Google user with FinFlow MFA enabled receives no session until verification. |
| **US5 — Password recovery (P3)** | Build the email request and code/new-password forms. Show the same request acknowledgment for all addresses and handle expired codes and retry cooldown. | Account eligibility remains open under FR-022; finalize it before implementing the backend rule or writing status-specific acceptance fixtures. Use a test mail sink for the eligible-account journey. |
| **US6 — Refresh and logout (P3)** | Coordinate one in-flight refresh per browser context; bound automatic retries and clear local auth state on revocation. Present explicit logout as signing out on all devices. | Requires US2 and the refresh/logout contract. Verify token rotation and that two independent browser sessions both lose access and refresh capability after logout. For HTTP 449, refresh at most once and retry only with a current opaque ID when safe; otherwise surface the failure. |
| **Integration / Release** | Add frontend flow checks to `specs/002-authentication/quickstart.md` and verify frontend build, tests, generated-client drift, and browser flows in CI. | Validate the MVP before the later stories. Run the browser flows against the agreed backend contract before feature completion. |

Before generating frontend implementation tasks, reconcile the authentication contract with the accepted clarifications: server-initiated Google sign-in and its MFA challenge outcome, all-device logout, and retry/cooldown responses. Resolve the password-reset eligibility policy before declaring the full plan ready.

---

## Complexity Tracking

Frontend client generation and browser validation are required work, not constitution exceptions. Full constitution compliance is not yet established; the open contract-first gate and the existing analysis findings must be addressed before implementation sign-off.
