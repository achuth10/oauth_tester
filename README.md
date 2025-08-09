# OAuth Test Provider

A comprehensive OAuth 2.0 provider built with FastAPI that can be used for testing integrations with platforms like Clerk. This provider implements the OAuth 2.0 Authorization Code flow with PKCE support and OpenID Connect compatibility.

## Features

- 🔐 **OAuth 2.0 Authorization Code Flow** with PKCE support
- 🆔 **OpenID Connect** compatible
- 👤 **User Management** with registration and authentication
- 🎨 **Modern Web UI** with Bootstrap styling
- 🔒 **Secure** password hashing and JWT tokens
- 📱 **Responsive** design for mobile and desktop
- 🚀 **Easy Integration** with Clerk and other OAuth clients

## Quick Start

### 1. Installation

```bash
# Clone or navigate to the project directory
cd oauth_tester

# Install dependencies
pip install -r requirements.txt
```

### 2. Environment Setup

Copy the example environment file and configure:

```bash
cp env.example .env
```

Edit `.env` with your preferred settings:

```env
SECRET_KEY=your-super-secret-key-here-change-this-in-production
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30
REFRESH_TOKEN_EXPIRE_DAYS=7

DATABASE_URL=sqlite:///./oauth_provider.db

HOST=0.0.0.0
PORT=8000
DEBUG=True

DEFAULT_CLIENT_ID=test_client_id
DEFAULT_CLIENT_SECRET=test_client_secret
DEFAULT_REDIRECT_URI=http://localhost:3000/auth/callback
```

### 3. Run the Server

```bash
python main.py
```

The server will start at `http://localhost:8000`

## Default Test Credentials

### User Account

- **Username:** `testuser`
- **Password:** `testpassword`
- **Email:** `test@example.com`

### OAuth Client

- **Client ID:** `test_client_id`
- **Client Secret:** `test_client_secret`
- **Redirect URI:** `http://localhost:3000/auth/callback`

## OAuth Endpoints

### Authorization Endpoint

```
GET /oauth/authorize
```

**Parameters:**

- `response_type=code` (required)
- `client_id` (required)
- `redirect_uri` (required)
- `scope` (optional, default: "openid profile email")
- `state` (recommended)
- `code_challenge` (optional, for PKCE)
- `code_challenge_method` (optional, "S256" or "plain")

### Token Endpoint

```
POST /oauth/token
```

**For Authorization Code Grant:**

- `grant_type=authorization_code`
- `code` (required)
- `redirect_uri` (required)
- `client_id` (required)
- `client_secret` (required)
- `code_verifier` (optional, for PKCE)

**For Refresh Token Grant:**

- `grant_type=refresh_token`
- `refresh_token` (required)
- `client_id` (required)
- `client_secret` (required)

### UserInfo Endpoint

```
GET /oauth/userinfo
Authorization: Bearer <access_token>
```

### Discovery Document

```
GET /oauth/.well-known/openid_configuration
```

## Integrating with Clerk

### Step 1: Configure Your OAuth Provider in Clerk

1. Go to your Clerk Dashboard
2. Navigate to **User & Authentication** → **Social Connections**
3. Click **Add connection** and select **Custom OAuth**
4. Configure the following settings:

**Basic Settings:**

- **Name:** `Test OAuth Provider`
- **Key:** `test_oauth`

**OAuth Configuration:**

- **Authorization URL:** `http://localhost:8000/oauth/authorize`
- **Token URL:** `http://localhost:8000/oauth/token`
- **User Info URL:** `http://localhost:8000/oauth/userinfo`
- **Client ID:** `test_client_id`
- **Client Secret:** `test_client_secret`

**Scopes:**

```
openid profile email
```

**Attribute Mapping:**

- **User ID:** `sub`
- **Email Address:** `email`
- **First Name:** `given_name`
- **Last Name:** `family_name`
- **Username:** `preferred_username`

### Step 2: Update Redirect URI

Update your OAuth provider's redirect URI to match Clerk's callback URL:

```env
DEFAULT_REDIRECT_URI=https://your-clerk-domain.clerk.accounts.dev/v1/oauth_callback
```

Or update it directly in your database/client configuration.

### Step 3: Test the Integration

1. Start your OAuth provider server
2. In your application, use Clerk's sign-in component
3. You should see "Sign in with Test OAuth Provider" as an option
4. Click it to test the OAuth flow

## API Usage Examples

### Authorization Code Flow

1. **Redirect user to authorization endpoint:**

```
http://localhost:8000/oauth/authorize?response_type=code&client_id=test_client_id&redirect_uri=http://localhost:3000/auth/callback&scope=openid%20profile%20email&state=random_state
```

2. **Exchange code for tokens:**

```bash
curl -X POST http://localhost:8000/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&code=AUTH_CODE&redirect_uri=http://localhost:3000/auth/callback&client_id=test_client_id&client_secret=test_client_secret"
```

3. **Get user info:**

```bash
curl -X GET http://localhost:8000/oauth/userinfo \
  -H "Authorization: Bearer ACCESS_TOKEN"
```

## PKCE Support

This provider supports PKCE (Proof Key for Code Exchange) for enhanced security:

1. **Generate code verifier and challenge:**

```javascript
// Generate random code verifier
const codeVerifier = base64URLEncode(
  crypto.getRandomValues(new Uint8Array(32))
);

// Generate code challenge
const codeChallenge = base64URLEncode(
  await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier))
);
```

2. **Include in authorization request:**

```
http://localhost:8000/oauth/authorize?...&code_challenge=CODE_CHALLENGE&code_challenge_method=S256
```

3. **Include verifier in token request:**

```bash
curl -X POST http://localhost:8000/oauth/token \
  -d "...&code_verifier=CODE_VERIFIER"
```

## Web Interface

The provider includes a modern web interface:

- **Home:** `http://localhost:8000/`
- **Login:** `http://localhost:8000/auth/login`
- **Register:** `http://localhost:8000/auth/register`
- **Profile:** `http://localhost:8000/profile`

## Database Schema

The provider uses SQLite by default with the following tables:

- `users` - User accounts
- `oauth_clients` - OAuth client applications
- `authorization_codes` - Temporary authorization codes
- `access_tokens` - Access tokens
- `refresh_tokens` - Refresh tokens

## Security Features

- ✅ Password hashing with bcrypt
- ✅ JWT token signing and verification
- ✅ PKCE support for OAuth flows
- ✅ Authorization code expiration (10 minutes)
- ✅ Access token expiration (1 hour)
- ✅ Refresh token expiration (7 days)
- ✅ Client credential validation
- ✅ Redirect URI validation

## Customization

### Adding Custom Scopes

1. Update the `OAuthClient` model to include your custom scopes
2. Modify the consent page template to display custom scope descriptions
3. Update the UserInfo endpoint to return additional claims based on scopes

### Custom User Fields

1. Add fields to the `User` model in `app/models.py`
2. Update the registration form and template
3. Modify the UserInfo endpoint to include new fields

### Styling

The UI uses Bootstrap 5 with custom CSS. Modify the styles in `templates/base.html` or add custom CSS files to the `static` directory.

## Production Considerations

⚠️ **This is a test/development OAuth provider. For production use:**

1. **Use a secure secret key** - Generate a strong, random secret key
2. **Use HTTPS** - OAuth requires HTTPS in production
3. **Use a production database** - Replace SQLite with PostgreSQL/MySQL
4. **Implement rate limiting** - Add rate limiting to prevent abuse
5. **Add logging and monitoring** - Implement comprehensive logging
6. **Review security settings** - Audit all security configurations
7. **Use RSA keys for JWT** - Consider using RSA instead of HMAC for JWT signing

## Troubleshooting

### Common Issues

1. **"Invalid client_id" error**

   - Verify the client ID in your OAuth client configuration
   - Check that the client is marked as active in the database

2. **"Invalid redirect_uri" error**

   - Ensure the redirect URI exactly matches the registered URI
   - Check for trailing slashes and protocol mismatches

3. **PKCE verification failed**

   - Verify code verifier generation and challenge calculation
   - Ensure the same verifier is used in both authorization and token requests

4. **Session issues**
   - Clear browser cookies and try again
   - Check that SESSION_MIDDLEWARE is properly configured

### Logs

Check the server logs for detailed error information. The server runs in debug mode by default and will show detailed error messages.

## License

This project is provided as-is for testing and educational purposes.
