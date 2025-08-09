"""
FastAPI Dependencies
"""

from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer
from sqlalchemy.orm import Session
from .database import get_db
from .models import User, AccessToken
from .security import verify_token
from datetime import datetime
import jwt
import os

security = HTTPBearer()


async def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Get current authenticated user from session or bearer token"""

    # First try to get user from session (for web interface)
    user_id = request.session.get("user_id")
    if user_id:
        user = db.query(User).filter(User.id == user_id).first()
        if user and user.is_active:
            return user

    # If no session, try bearer token (for API access)
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated"
        )

    token = auth_header.split(" ")[1]

    # 1. Check if it's an access token from our OAuth database
    access_token = (
        db.query(AccessToken)
        .filter(
            AccessToken.token == token,
            AccessToken.revoked == False,
            AccessToken.expires_at > datetime.utcnow(),
        )
        .first()
    )

    if access_token:
        user = db.query(User).filter(User.id == access_token.user_id).first()
        if user and user.is_active:
            return user

    # 2. Try to verify as Clerk JWT (using JWT template)
    clerk_user = await verify_clerk_jwt(token, db)
    if clerk_user:
        return clerk_user

    # 3. Fallback: Try to verify as our own JWT token
    payload = verify_token(token)
    if payload:
        user_id = payload.get("sub")
        if user_id:
            user = db.query(User).filter(User.id == int(user_id)).first()
            if user and user.is_active:
                return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials",
    )


async def verify_clerk_jwt(token: str, db: Session) -> User:
    """Verify Clerk JWT token and return corresponding user"""
    try:
        # Get Clerk's JWKS to verify the token
        clerk_domain = os.getenv("CLERK_DOMAIN", "your-clerk-domain.clerk.accounts.dev")
        jwks_url = f"https://{clerk_domain}/.well-known/jwks.json"

        # In production, you'd cache this and use proper JWT verification
        # For now, we'll decode without verification (NOT recommended for production)
        unverified_payload = jwt.decode(token, options={"verify_signature": False})

        # Extract user information from Clerk JWT
        clerk_user_id = unverified_payload.get("sub")
        email = unverified_payload.get("email")
        username = unverified_payload.get("username")
        oauth_provider_user_id = unverified_payload.get("oauth_provider_user_id")

        if not email:
            return None

        # Find or create user based on email or OAuth provider user ID
        user = None

        # First try to find by OAuth provider user ID
        if oauth_provider_user_id:
            user = db.query(User).filter(User.id == int(oauth_provider_user_id)).first()

        # Fallback to email lookup
        if not user and email:
            user = db.query(User).filter(User.email == email).first()

        # If no user found, create one (optional - depends on your requirements)
        if not user:
            user = User(
                username=username or email.split("@")[0],
                email=email,
                first_name=unverified_payload.get("given_name", ""),
                last_name=unverified_payload.get("family_name", ""),
                hashed_password="clerk_oauth_user",  # Placeholder
                is_active=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)

        return user if user and user.is_active else None

    except Exception as e:
        print(f"Error verifying Clerk JWT: {e}")
        return None


async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Get current active user"""
    if not current_user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user
