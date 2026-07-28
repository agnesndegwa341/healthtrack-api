from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select
from datetime import datetime
from database.session import get_session, create_db_and_tables
from models.user import User, UserCreate, UserResponse
from auth import (
    hash_password, verify_password, create_access_token,
    get_current_active_user, get_current_admin
)

app = FastAPI(title="HealthTrack API", version="1.0.0")

@app.on_event("startup")
def on_startup():
    create_db_and_tables()

@app.get("/")
def read_root():
    return {"message": "Welcome to HealthTrack API"}

# REGISTRATION ENDPOINT
@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(user_data: UserCreate, session: Session = Depends(get_session)):
    """Register a new user."""
    existing_user = session.exec(select(User).where(User.username == user_data.username)).first()
    if existing_user:
        raise HTTPException(status_code=409, detail="Username already registered")
    
    existing_email = session.exec(select(User).where(User.email == user_data.email)).first()
    if existing_email:
        raise HTTPException(status_code=409, detail="Email already registered")

    hashed_pw = hash_password(user_data.password)
    
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hashed_pw,
        full_name=user_data.full_name,
        role=user_data.role
    )
    session.add(new_user)
    session.commit()
    session.refresh(new_user)
    return new_user

# LOGIN ENDPOINT
@app.post("/login")
def login_user(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session)
):
    """Login a user and return a JWT token."""
    user = session.exec(select(User).where(User.username == form_data.username)).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()

    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

# LOGOUT ENDPOINT
@app.post("/logout")
def logout_user(current_user: User = Depends(get_current_active_user)):
    """Logout a user (client-side token removal)."""
    return {"success": True, "message": "Successfully logged out. Please remove token locally."}

# PROTECTED ENDPOINT: GET CURRENT USER PROFILE
@app.get("/users/me", response_model=UserResponse)
def get_current_user_profile(current_user: User = Depends(get_current_active_user)):
    """Get the current user's profile."""
    return current_user

# PROTECTED ENDPOINT: LIST ALL USERS (ADMIN ONLY)
@app.get("/users", response_model=list[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 10,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session)
):
    """List all users (admin only)."""
    users = session.exec(select(User).offset(skip).limit(limit)).all()
    return users