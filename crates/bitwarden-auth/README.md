# Bitwarden Auth

Contains the implementation of the auth functionality for the Bitwarden Password Manager.

## Send Access

- Manages obtaining send access tokens for accessing secured send endpoints.

## Login

**LoginClient**: Authenticates Bitwarden users to obtain access tokens.

### Available Login Methods

- **Password**: Email and master password authentication (2FA not yet supported)
  - See [crate::login::LoginClient::login_via_password]
- **Future**: SSO, device-based, etc.

### Auth Requests

- [crate::AuthClient::new_auth_request] generates the key pair and access code for a
  login-with-device or admin approval request, posts it, and returns its fingerprint.
- [crate::AuthClient::auth_request_fingerprint] derives the fingerprint of a pending request.
- [crate::AuthClient::approve_auth_request] shares the user key with a request whose fingerprint the
  user confirmed.
