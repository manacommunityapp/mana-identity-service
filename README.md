# mana-identity-service

Authoritative authentication, credential recovery, MFA, OIDC federation, OTP orchestration, active session lifecycle, RSA credential encryption, and identity KYC microservice.

## Responsibilities & Boundaries
- **Owns**:
  - `POST /api/auth/login` (supports both standard credentials and RSA-encrypted `encryptedPassword` using `GET /api/auth/public-key`), `/api/v1/auth/**`
  - `POST /api/auth/register`, `POST /api/auth/refresh`, `POST /api/auth/logout`
  - `GET /api/auth/communities` & `POST /api/auth/switch-community` (verifies active membership before issuing a community-scoped token)
  - `POST /api/auth/forgot-password` & `POST /api/auth/reset-password`
  - TOTP MFA (`/api/auth/mfa/**`), OIDC login (`/api/auth/oidc/login`), Email OTP (`/api/otp/**` delegating email delivery to `mana-notification-service`), Admin sessions (`/api/admin/sessions/**`), User profile & Identity KYC (`/api/profile`, `/api/kyc/**`)
- **Does NOT own**:
  - Community records, module toggles, RBAC permissions, menu permissions, family members, or DPDP privacy dashboards (those remain in `mana-community-service`)
  - SMTP/SMS delivery mechanics (delegated via `NotificationClient` / `AUTH_OTP_REQUESTED` domain event)

## Build & Verification
```powershell
.\mvnw.cmd test
```
