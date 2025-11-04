# jwt_wrapper.py for FastAPI

from jose import jwt
from jose.exceptions import ExpiredSignatureError, JWTError
import os
from datetime import datetime, timezone
from fastapi import Request, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from functools import wraps
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv('SECRET_KEY')
TOKEN_CUTOFF_DATE = datetime(2026, 11, 12, tzinfo=timezone.utc)
CLIENT_CREDENTIALS = {
    'client_id': os.getenv('STATIC_CLIENT_ID'),
    'client_secret': os.getenv('STATIC_CLIENT_SECRET')
}

security = HTTPBearer()

# ✅ Generate token using both client_id and client_secret
def generate_token(client_id: str, client_secret: str):
    print("Generating token with client_id:", client_id)
    print("Generating token with client_secret:", client_secret)

    if datetime.now(tz=timezone.utc) >= TOKEN_CUTOFF_DATE:
        raise Exception("Your access to API Assistant has expired. Please contact Abacus to renew your subscription.")

    # 🔸 Verify provided credentials against env values
    if client_id != CLIENT_CREDENTIALS["client_id"] or client_secret != CLIENT_CREDENTIALS["client_secret"]:
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    # 🔹 Include both client_id and client_secret in payload
    payload = {
        "client_id": client_id,
        "client_secret": client_secret,
    }

    # Static deterministic token (no exp)
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def token_required(func):
    @wraps(func)
    async def wrapper(*args, request: Request = None, **kwargs):
        # ✅ Find the request object
        if not request:
            for arg in args:
                if isinstance(arg, Request):
                    request = arg
                    break

        if not request:
            raise HTTPException(status_code=500, detail="Request object not found")

        # ✅ Check Authorization header
        auth_header = request.headers.get('Authorization')
        if not auth_header:
            raise HTTPException(status_code=401, detail="Authorization header is missing")

        try:
            token = auth_header.split(" ")[1]
            print("Incoming Token:", token)

            expected_token = generate_token(
                CLIENT_CREDENTIALS["client_id"],
                CLIENT_CREDENTIALS["client_secret"]
            )
            print("Expected Token:", expected_token)

            decoded_token = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

            # ✅ Check client_id and client_secret in token
            if (
                decoded_token.get("client_id") != CLIENT_CREDENTIALS["client_id"] or
                decoded_token.get("client_secret") != CLIENT_CREDENTIALS["client_secret"]
            ):
                raise HTTPException(status_code=401, detail="Token mismatch. Unauthorized access.")

            # Optional: attach client_id to request state
            request.state.client_id = decoded_token["client_id"]

        except ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Token has expired")
        except JWTError:
            raise HTTPException(status_code=401, detail="Invalid or malformed token")

        # ✅ Pass request properly to the wrapped route
        return await func(request=request, *args, **kwargs)

    return wrapper


# ✅ Dependency for alternate usage in routes
async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        decoded_token = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

        if (
            decoded_token.get("client_id") != CLIENT_CREDENTIALS["client_id"] or
            decoded_token.get("client_secret") != CLIENT_CREDENTIALS["client_secret"]
        ):
            raise HTTPException(status_code=401, detail="Token mismatch. Unauthorized access.")

        return decoded_token["client_id"]

    except ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or malformed token")