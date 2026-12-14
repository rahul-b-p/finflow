# FinFlow Frontend — React.js

[![Framework](https://img.shields.io/badge/Framework-React%2018%2B-61DAFB.svg)](https://react.dev/)
[![Build Tool](https://img.shields.io/badge/Build%20Tool-Vite-646CFF.svg)](https://vitejs.dev/)
[![API Contract](https://img.shields.io/badge/API-OpenAPI%203.0%20Generated-green.svg)](https://swagger.io/specification/)
[![Styling](https://img.shields.io/badge/Styling-Tailwind%20CSS%20%2F%20Modern%20CSS-38B2AC.svg)](https://tailwindcss.com/)
[![State Management](https://img.shields.io/badge/State-Zustand%20%2B%20TanStack%20Query-FF4154.svg)](https://tanstack.com/query)

The FinFlow frontend is a responsive, modern Single Page Application (SPA) built with **React.js** and **Vite**. It delivers intuitive financial service management for end users and powerful workflow and audit tools for administrators. The frontend strictly follows a **Contract-First approach**, consuming backend OpenAPI specifications to generate typed API clients and models.

---

## Table of Contents

- [Overview & Portals](#overview--portals)
- [Contract-First API Integration](#contract-first-api-integration)
- [Project Architecture](#project-architecture)
- [Client Security & Obfuscated Token Handling](#client-security--obfuscated-token-handling)
  - [Encrypted ID Exchange](#encrypted-id-exchange)
  - [Automatic Refresh & Retry Interceptor](#automatic-refresh--retry-interceptor)
- [Portals & User Journeys](#portals--user-journeys)
  - [User Portal](#user-portal)
  - [Admin Portal & Audit Trail Viewer](#admin-portal--audit-trail-viewer)
- [Prerequisites & Getting Started](#prerequisites--getting-started)
- [Available Scripts](#available-scripts)
- [Environment Configuration](#environment-configuration)
- [State Management & Data Fetching](#state-management--data-fetching)

---

## Overview & Portals

The frontend houses two primary interfaces within a unified application:
1. **User Financial Portal**: Dedicated to personal finance, bill payments, dynamic service subscriptions, UPI payment gateway interactions, and privilege requests.
2. **Admin Operations Portal**: Dedicated to dynamic service onboarding, BPMN workflow step configuration, privilege approvals, and system-wide audit trail inspection powered by backend shadow audit tables.

---

## Contract-First API Integration

The sign-in page uses `openapi-fetch` with TypeScript types generated from `backend/api/openapi/finflow-auth-api.yaml`. Run `npm run generate:api` from `frontend/` after changing the contract and commit the updated `src/api/generated/auth.ts`.

---

## Project Architecture

```text
frontend/
├── index.html                   # HTML entry point
├── package.json                 # Dependencies and scripts
├── vite.config.ts               # Vite configuration & proxy settings
├── public/                      # Static assets and icons
└── src/
    ├── main.tsx                 # React DOM mount point
    ├── App.tsx                  # Root router and global providers
    ├── api/
    │   ├── generated/           # Auto-generated OpenAPI TypeScript models & client
    │   ├── apiClient.ts         # Axios instance with auth & token-refresh interceptors
    │   ├── authApi.ts           # OAuth2 and 2FA endpoints
    │   ├── servicesApi.ts       # Service catalog endpoints
    │   ├── paymentsApi.ts       # UPI payment integration endpoints
    │   ├── auditApi.ts          # Endpoints fetching per-table shadow audit logs & diffs
    │   └── adminApi.ts          # Admin approvals, workflows, and catalog operations
    ├── assets/                  # Images, SVGs, and brand styling
    ├── components/
    │   ├── common/              # Buttons, modals, form inputs, toast alerts
    │   ├── layout/              # Navbar, Sidebar, AppShell
    │   ├── audit/               # Audit timeline, diff comparison viewers
    │   └── guards/              # ProtectedRoute, RoleBasedRoute, TwoFactorRoute
    ├── context/                 # AuthContext and ThemeContext
    ├── hooks/                   # Custom hooks (useAuth, useServices, useUPIPayment, useAuditLogs)
    ├── pages/
    │   ├── auth/                # Login, OAuth Callback, 2FA Verification
    │   ├── user/                # User Dashboard, Services, Payments, History
    │   └── admin/               # Service Builder, Workflow Designer, Approvals, Audit Logs
    └── styles/                  # Global styles, variables, and typography
```

---

## Client Security & Obfuscated Token Handling

### Encrypted ID Exchange
To prevent ID enumeration and data scraping, the client never receives raw database IDs (e.g., UUIDs or database sequence IDs):
- The backend emits obfuscated tokens bound to the user's active session.
- The React application sends these tokens in path parameters and request bodies as transparent identifiers.

### Automatic Refresh & Retry Interceptor
When an ID token cannot be decrypted (e.g. session refreshed or token expired):
1. The backend returns an HTTP `449 Retry With New Token` response.
2. The Axios response interceptor catches the `449` status:
   - Requests a refreshed session token from `/api/v1/auth/token-refresh`.
   - Automatically replays the original request with the fresh token.
3. **Session Lockout Handling**:
   - If 3 consecutive decryption failures occur within the same session, the backend terminates the session.
   - The interceptor detects session invalidation, clears local state, and redirects the user to `/login` with an informative notification.

```typescript
// Sample Axios Interceptor logic
apiClient.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;
    if (error.response?.status === 449 && !originalRequest._retry) {
      originalRequest._retry = true;
      try {
        await authApi.refreshToken();
        return apiClient(originalRequest);
      } catch (refreshErr) {
        useAuthStore.getState().logout("Session expired due to token decryption errors.");
      }
    }
    return Promise.reject(error);
  }
);
```

---

## Portals & User Journeys

### User Portal
- **Dashboard**: High-level snapshot of upcoming payments, active services, and recent payment history.
- **Service Catalog**: Browse available financial utilities and submit privilege access requests.
- **Payment Gateway Flow**: Trigger seamless UPI intent/QR code payments, track payment states, and upload payment confirmation screenshots.
- **Notification Center**: Real-time in-app alerts and delivery history.

### Admin Portal & Audit Trail Viewer
- **Service Management**: Add, modify, or archive service offerings without redeploying code.
- **Workflow Builder**: Configure visual BPMN stages for each service (due notices, reminder schedules, payment validation steps).
- **Privilege Request Manager**: Review, approve, or reject user access requests with automatic privilege assignment upon approval.
- **Audit Viewer**: Filter, search, and view historical revisions backed by per-table shadow audit tables (`users_aud`, `services_aud`, `payments_aud`), featuring point-in-time diff inspections with tokenized user identifiers.

---

## Prerequisites & Getting Started

The current application has password sign-in at `/login` and the Member overview at `/`. Sign in with an active account against the running backend. The overview is a layout only; payment and service data are not connected. The tab forgets sign-in on reload, expiry, or selecting **Sign out of this tab**; this is not server-side session revocation. MFA verification, Google sign-in, recovery, and refresh are not wired into this UI.

With Node.js 22.12+ and npm, from the repository root:

```sh
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5173>. Vite proxies `/api/` to Spring Boot at `localhost:8080`. No frontend `.env` file is required. For a combined Docker deployment, see [the deployment guide](../deploy/README.md#run-the-full-stack).

---

## Available Scripts

| Command | Action |
| :--- | :--- |
| `npm run dev` | Starts the Vite development server with Hot Module Replacement (HMR). |
| `npm run typecheck` | Checks TypeScript without emitting files. |
| `npm run build` | Type-checks and bundles static assets into `dist/`. |
| `npm run test` | Runs unit and component tests with Vitest / React Testing Library. |

---

## Environment Configuration

Use same-origin `/api/` paths for generated API clients. Vite proxies them in development; Nginx forwards them in Docker. Backend credentials and secrets must never be configured as frontend environment variables.

---

## State Management & Data Fetching

- **Server State**: Managed via **TanStack Query (React Query)** for declarative caching, background refetching, and optimistic updates.
- **Client State**: Light-weight stores powered by **Zustand** for active session tokens, user privileges, and theme states.
