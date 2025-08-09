"""
OAuth 2.0 Provider Implementation
"""

from fastapi import APIRouter, Depends, HTTPException, Request, Form, Query
from fastapi.responses import RedirectResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from urllib.parse import urlencode
import hashlib
import base64
import logging
from datetime import datetime

from .database import get_db
from .models import User, OAuthClient, AuthorizationCode, AccessToken, RefreshToken
from .dependencies import get_current_user
from .security import create_id_token

# Setup logging
logger = logging.getLogger(__name__)

oauth_router = APIRouter()
templates = Jinja2Templates(directory="templates")


@oauth_router.get("/authorize")
async def authorize_endpoint(
    request: Request,
    response_type: str = Query(...),
    client_id: str = Query(...),
    redirect_uri: str = Query(...),
    scope: str = Query("openid profile email"),
    state: str = Query(None),
    code_challenge: str = Query(None),
    code_challenge_method: str = Query(None),
    access_type: str = Query(None),  # Optional parameter for offline access
    db: Session = Depends(get_db),
):
    """OAuth 2.0 Authorization Endpoint"""

    # Log the incoming request
    logger.info(f"OAuth authorize request received:")
    logger.info(f"  client_id: {client_id}")
    logger.info(f"  response_type: {response_type}")
    logger.info(f"  redirect_uri: {redirect_uri}")
    logger.info(f"  scope: {scope}")
    logger.info(f"  state: {state}")
    logger.info(f"  access_type: {access_type}")
    logger.info(f"  code_challenge: {code_challenge}")
    logger.info(f"  code_challenge_method: {code_challenge_method}")
    logger.info(f"  Full URL: {request.url}")

    # Validate client
    logger.info(f"Looking up client with ID: {client_id}")
    client = (
        db.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True)
        .first()
    )

    if not client:
        logger.error(f"Client not found or inactive: {client_id}")
        raise HTTPException(status_code=400, detail="Invalid client_id")

    logger.info(f"Client found: {client.client_name}")
    logger.info(f"Client redirect URIs: {client.redirect_uris}")

    # Validate redirect URI - hardcode Clerk debug callback
    allowed_uris_from_db = client.redirect_uris.split(",")
    allowed_uris_clean = [uri.strip() for uri in allowed_uris_from_db]

    # Hardcode Clerk debug callback URI
    clerk_debug_uri = "https://dapi.clerk.com/v1/oauth_debug/callback"
    allowed_uris_clean.append(clerk_debug_uri)

    logger.info(
        f"Allowed redirect URIs (including hardcoded Clerk debug): {allowed_uris_clean}"
    )
    logger.info(f"Requested redirect URI: {redirect_uri}")

    if redirect_uri not in allowed_uris_clean:
        logger.error(
            f"Invalid redirect_uri: {redirect_uri} not in {allowed_uris_clean}"
        )
        raise HTTPException(status_code=400, detail="Invalid redirect_uri")

    # Validate response_type
    if response_type != "code":
        error_params = {
            "error": "unsupported_response_type",
            "error_description": "Only authorization code flow is supported",
        }
        if state:
            error_params["state"] = state

        error_url = f"{redirect_uri}?{urlencode(error_params)}"
        return RedirectResponse(url=error_url, status_code=302)

    # Check if user is logged in
    try:
        user = await get_current_user(request, db)
        # User is logged in, show consent page
        return templates.TemplateResponse(
            "consent.html",
            {
                "request": request,
                "client": client,
                "scopes": scope.split(),
                "redirect_uri": redirect_uri,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": code_challenge_method,
                "response_type": response_type,
                "client_id": client_id,
                "scope": scope,
            },
        )
    except HTTPException:
        # User not logged in, redirect to login with return URL
        login_url = f"/auth/login?{urlencode({'redirect_uri': request.url})}"
        return RedirectResponse(url=login_url, status_code=302)


@oauth_router.post("/authorize")
async def authorize_consent(
    request: Request,
    action: str = Form(...),
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form(...),
    state: str = Form(None),
    code_challenge: str = Form(None),
    code_challenge_method: str = Form(None),
    response_type: str = Form(...),
    db: Session = Depends(get_db),
):
    """Handle consent form submission"""

    # Log the consent form submission
    logger.info(f"OAuth consent form submitted:")
    logger.info(f"  action: {action}")
    logger.info(f"  client_id: {client_id}")
    logger.info(f"  redirect_uri: {redirect_uri}")
    logger.info(f"  scope: {scope}")
    logger.info(f"  state: {state}")
    logger.info(f"  code_challenge: {code_challenge}")
    logger.info(f"  code_challenge_method: {code_challenge_method}")
    logger.info(f"  response_type: {response_type}")

    # Get current user
    try:
        user = await get_current_user(request, db)
        logger.info(f"Current user: {user.username} (ID: {user.id})")
    except HTTPException:
        logger.error("User not authenticated during consent")
        # Redirect to login if not authenticated
        login_url = f"/auth/login?{urlencode({'redirect_uri': request.url})}"
        return RedirectResponse(url=login_url, status_code=302)

    # Handle denial
    if action == "deny":
        error_params = {
            "error": "access_denied",
            "error_description": "User denied the request",
        }
        if state:
            error_params["state"] = state

        error_url = f"{redirect_uri}?{urlencode(error_params)}"
        return RedirectResponse(url=error_url, status_code=302)

    # Handle approval
    if action == "approve":
        logger.info("User approved OAuth consent")

        # Validate client again
        client = (
            db.query(OAuthClient)
            .filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True)
            .first()
        )

        if not client:
            logger.error(f"Client validation failed during approval: {client_id}")
            raise HTTPException(status_code=400, detail="Invalid client")

        logger.info(f"Creating authorization code for client: {client.client_name}")

        # Create authorization code
        auth_code = AuthorizationCode.create_code(
            client_id=client_id,
            user_id=user.id,
            redirect_uri=redirect_uri,
            scopes=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
        )

        db.add(auth_code)
        db.commit()

        logger.info(f"Authorization code created: {auth_code.code}")
        logger.info(f"Code expires at: {auth_code.expires_at}")

        # Redirect back to client with authorization code
        response_params = {"code": auth_code.code}
        if state:
            response_params["state"] = state

        response_url = f"{redirect_uri}?{urlencode(response_params)}"
        logger.info(f"Redirecting to: {response_url}")
        return RedirectResponse(url=response_url, status_code=302)

    raise HTTPException(status_code=400, detail="Invalid action")


@oauth_router.post("/token")
async def token_endpoint(
    request: Request,
    grant_type: str = Form(...),
    code: str = Form(None),
    redirect_uri: str = Form(None),
    client_id: str = Form(None),
    client_secret: str = Form(None),
    code_verifier: str = Form(None),
    refresh_token: str = Form(None),
    db: Session = Depends(get_db),
):
    """OAuth 2.0 Token Endpoint"""

    # Log the token request
    logger.info(f"OAuth token request received:")
    logger.info(f"  grant_type: {grant_type}")
    logger.info(f"  code: {code}")
    logger.info(f"  redirect_uri: {redirect_uri}")
    logger.info(f"  client_id: {client_id}")
    logger.info(f"  client_secret: {'***' if client_secret else None}")
    logger.info(f"  code_verifier: {'***' if code_verifier else None}")
    logger.info(f"  refresh_token: {'***' if refresh_token else None}")

    # Handle different grant types
    if grant_type == "authorization_code":
        return await handle_authorization_code_grant(
            code, redirect_uri, client_id, client_secret, code_verifier, db
        )
    elif grant_type == "refresh_token":
        return await handle_refresh_token_grant(
            refresh_token, client_id, client_secret, db
        )
    else:
        logger.error(f"Unsupported grant type: {grant_type}")
        raise HTTPException(status_code=400, detail="Unsupported grant type")


async def handle_authorization_code_grant(
    code: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str,
    code_verifier: str,
    db: Session,
):
    """Handle authorization code grant"""

    if not code or not redirect_uri or not client_id:
        raise HTTPException(status_code=400, detail="Missing required parameters")

    # Validate client
    client = (
        db.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True)
        .first()
    )

    if not client or client.client_secret != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    # Find and validate authorization code
    auth_code = (
        db.query(AuthorizationCode)
        .filter(
            AuthorizationCode.code == code,
            AuthorizationCode.used == False,
            AuthorizationCode.expires_at > datetime.utcnow(),
        )
        .first()
    )

    if not auth_code:
        raise HTTPException(
            status_code=400, detail="Invalid or expired authorization code"
        )

    # Validate redirect URI
    if auth_code.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="Invalid redirect_uri")

    # Validate client ID
    if auth_code.client_id != client_id:
        raise HTTPException(status_code=400, detail="Invalid client_id")

    # Validate PKCE if present
    if auth_code.code_challenge:
        if not code_verifier:
            raise HTTPException(status_code=400, detail="Code verifier required")

        if auth_code.code_challenge_method == "S256":
            verifier_hash = hashlib.sha256(code_verifier.encode()).digest()
            verifier_challenge = (
                base64.urlsafe_b64encode(verifier_hash).decode().rstrip("=")
            )
            if verifier_challenge != auth_code.code_challenge:
                raise HTTPException(status_code=400, detail="Invalid code verifier")
        elif auth_code.code_challenge_method == "plain":
            if code_verifier != auth_code.code_challenge:
                raise HTTPException(status_code=400, detail="Invalid code verifier")

    # Mark code as used
    auth_code.used = True

    # Get user
    user = db.query(User).filter(User.id == auth_code.user_id).first()
    if not user:
        raise HTTPException(status_code=400, detail="User not found")

    # Create access token
    access_token = AccessToken.create_token(
        client_id=client_id, user_id=user.id, scopes=auth_code.scopes
    )
    db.add(access_token)
    db.flush()  # Get the ID

    # Create refresh token
    refresh_token_obj = RefreshToken.create_token(
        client_id=client_id, user_id=user.id, access_token_id=access_token.id
    )
    db.add(refresh_token_obj)

    db.commit()

    # Prepare response
    response_data = {
        "access_token": access_token.token,
        "token_type": "Bearer",
        "expires_in": 3600,  # 1 hour
        "refresh_token": refresh_token_obj.token,
        "scope": auth_code.scopes,
    }

    # Add ID token if openid scope is requested
    if "openid" in auth_code.scopes:
        id_token = create_id_token(user.to_dict(), client_id)
        response_data["id_token"] = id_token

    return JSONResponse(content=response_data)


async def handle_refresh_token_grant(
    refresh_token: str, client_id: str, client_secret: str, db: Session
):
    """Handle refresh token grant"""

    if not refresh_token or not client_id or not client_secret:
        raise HTTPException(status_code=400, detail="Missing required parameters")

    # Validate client
    client = (
        db.query(OAuthClient)
        .filter(OAuthClient.client_id == client_id, OAuthClient.is_active == True)
        .first()
    )

    if not client or client.client_secret != client_secret:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    # Find refresh token
    refresh_token_obj = (
        db.query(RefreshToken)
        .filter(
            RefreshToken.token == refresh_token,
            RefreshToken.revoked == False,
            RefreshToken.expires_at > datetime.utcnow(),
        )
        .first()
    )

    if not refresh_token_obj:
        raise HTTPException(status_code=400, detail="Invalid or expired refresh token")

    # Validate client
    if refresh_token_obj.client_id != client_id:
        raise HTTPException(status_code=400, detail="Invalid client")

    # Get old access token to get scopes
    old_access_token = (
        db.query(AccessToken)
        .filter(AccessToken.id == refresh_token_obj.access_token_id)
        .first()
    )

    if not old_access_token:
        raise HTTPException(status_code=400, detail="Associated access token not found")

    # Revoke old access token
    old_access_token.revoked = True

    # Create new access token
    new_access_token = AccessToken.create_token(
        client_id=client_id,
        user_id=refresh_token_obj.user_id,
        scopes=old_access_token.scopes,
    )
    db.add(new_access_token)

    # Update refresh token to point to new access token
    refresh_token_obj.access_token_id = new_access_token.id

    db.commit()

    return JSONResponse(
        content={
            "access_token": new_access_token.token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh_token,
            "scope": old_access_token.scopes,
        }
    )


@oauth_router.get("/userinfo")
async def userinfo_endpoint(request: Request, db: Session = Depends(get_db)):
    """OpenID Connect UserInfo Endpoint"""

    # Get current user from access token
    user = await get_current_user(request, db)

    # Return user info according to OpenID Connect spec
    user_info = {
        "sub": str(user.id),
        "email": user.email,
        "email_verified": True,
        "name": f"{user.first_name} {user.last_name}".strip(),
        "given_name": user.first_name,
        "family_name": user.last_name,
        "preferred_username": user.username,
    }

    return JSONResponse(content=user_info)


@oauth_router.get("/.well-known/openid_configuration")
async def openid_configuration(request: Request):
    """OpenID Connect Discovery Document"""

    # Use the request's base URL to make it work with ngrok
    base_url = f"{request.url.scheme}://{request.url.netloc}"

    config = {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/oauth/authorize",
        "token_endpoint": f"{base_url}/oauth/token",
        "userinfo_endpoint": f"{base_url}/oauth/userinfo",
        "jwks_uri": f"{base_url}/oauth/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["HS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
        "claims_supported": [
            "sub",
            "email",
            "email_verified",
            "name",
            "given_name",
            "family_name",
            "preferred_username",
        ],
        "code_challenge_methods_supported": ["S256", "plain"],
    }

    return JSONResponse(content=config)


@oauth_router.get("/.well-known/jwks.json")
async def jwks_endpoint():
    """JSON Web Key Set endpoint"""

    # For simplicity, we're using HMAC which doesn't require public keys
    # In production, you might want to use RSA keys
    return JSONResponse(content={"keys": []})
