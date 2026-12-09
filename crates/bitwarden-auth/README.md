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

- [crate::login::LoginClient::new_auth_request] generates the key pair, fingerprint phrase and
  access code for a login-with-device or admin approval request. The SDK does not send the request;
  the caller posts the public key to the server itself.
