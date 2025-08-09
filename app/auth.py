"""
Authentication Routes
"""

from fastapi import APIRouter, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session


from .database import get_db
from .models import User
from .security import verify_password, get_password_hash, create_access_token
from datetime import timedelta

auth_router = APIRouter()
templates = Jinja2Templates(directory="templates")


@auth_router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, redirect_uri: str = None):
    """Display login page"""
    return templates.TemplateResponse(
        "login.html", {"request": request, "redirect_uri": redirect_uri}
    )


@auth_router.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    redirect_uri: str = Form(None),
    db: Session = Depends(get_db),
):
    """Handle login form submission"""

    # Authenticate user
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.hashed_password):
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "error": "Invalid username or password",
                "redirect_uri": redirect_uri,
            },
        )

    if not user.is_active:
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "error": "Account is disabled",
                "redirect_uri": redirect_uri,
            },
        )

    # Set session
    request.session["user_id"] = user.id
    request.session["username"] = user.username

    # Redirect to specified URI or default
    if redirect_uri:
        return RedirectResponse(url=redirect_uri, status_code=303)
    else:
        return RedirectResponse(url="/profile", status_code=303)


@auth_router.get("/logout")
async def logout(request: Request):
    """Logout user"""
    request.session.clear()
    return RedirectResponse(url="/", status_code=303)


@auth_router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    """Display registration page"""
    return templates.TemplateResponse("register.html", {"request": request})


@auth_router.post("/register")
async def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    first_name: str = Form(...),
    last_name: str = Form(...),
    db: Session = Depends(get_db),
):
    """Handle user registration"""

    # Check if user already exists
    existing_user = (
        db.query(User)
        .filter((User.username == username) | (User.email == email))
        .first()
    )

    if existing_user:
        error = "Username or email already exists"
        return templates.TemplateResponse(
            "register.html", {"request": request, "error": error}
        )

    # Create new user
    hashed_password = get_password_hash(password)
    new_user = User(
        username=username,
        email=email,
        hashed_password=hashed_password,
        first_name=first_name,
        last_name=last_name,
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    # Set session
    request.session["user_id"] = new_user.id
    request.session["username"] = new_user.username

    return RedirectResponse(url="/profile", status_code=303)


# API endpoints for token-based authentication
@auth_router.post("/token")
async def login_for_access_token(
    username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)
):
    """OAuth2 compatible token endpoint"""
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token_expires = timedelta(minutes=30)
    access_token = create_access_token(
        data={"sub": str(user.id)}, expires_delta=access_token_expires
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": 1800,  # 30 minutes
    }
