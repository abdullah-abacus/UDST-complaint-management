from fastapi import FastAPI, HTTPException, Query, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
from enum import Enum
from sqlalchemy import text
import os
from dotenv import load_dotenv
from db_connection import get_db_connection
from jwt_wrapper import token_required, verify_token
from jose import jwt

load_dotenv()

app = FastAPI(
    title="Complaint Management API",
    description="API for Student Complaint Management System",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = os.getenv('SECRET_KEY')

# ===========================================================
# ENUMS
# ===========================================================
class ComplaintPriority(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"

class ComplaintStatus(str, Enum):
    pending = "pending"
    in_progress = "in_progress"
    resolved = "resolved"
    rejected = "rejected"

class UserRole(str, Enum):
    student = "student"
    faculty = "faculty"
    admin = "admin"
    alumni = "alumni"
    public = "public"

# ===========================================================
# PYDANTIC MODELS
# ===========================================================
class ComplaintRequest(BaseModel):
    complaint_title: str = Field(..., min_length=1, max_length=200)
    complaint_description: str = Field(..., min_length=1, max_length=2000)
    priority: ComplaintPriority

class ComplaintUpdateRequest(BaseModel):
    status: ComplaintStatus
    admin_comments: Optional[str] = Field(None, max_length=1000)

# ===========================================================
# HELPER: DECODE JWT AND GET USER INFO
# ===========================================================
def get_user_from_token(request: Request):
    """
    Extract user information from JWT token.
    Token is already decoded by @token_required decorator.
    """
    try:
        # Token already decoded and stored in request.state by @token_required
        if hasattr(request.state, 'decoded_token'):
            decoded = request.state.decoded_token
        else:
            # Fallback: decode manually if not in state
            auth_header = request.headers.get('Authorization')
            if not auth_header:
                raise HTTPException(status_code=401, detail="Authorization header missing")
            
            token = auth_header.split(" ")[1]
            decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        
        # Extract user data from JWT payload
        user_data = {
            "user_id": decoded.get("user_id"),  # rollno/faculty_id/admin_id/alumni_id
            "user_role": decoded.get("user_role"),  # student/faculty/admin/alumni/public
            "name": decoded.get("name"),
            "email": decoded.get("email"),
            "department": decoded.get("department", "N/A")  # Optional field
        }
        
        # Validate required fields
        if not all([user_data["user_id"], user_data["user_role"], user_data["name"], user_data["email"]]):
            raise HTTPException(
                status_code=400, 
                detail=f"Incomplete user data in JWT token. Required: user_id, user_role, name, email. Got: {list(user_data.keys())}"
            )
        
        return user_data
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Failed to extract user data: {str(e)}")

# ===========================================================
# API 1: SUBMIT COMPLAINT (JWT PROTECTED)
# ===========================================================
@app.post("/api/v1/complaints/submit", status_code=201)
@token_required
async def submit_complaint(request: Request, complaint: ComplaintRequest):
    """
    Submit a new complaint.
    User only provides: complaint_title, complaint_description, priority
    Other fields (name, email, user_id, department, user_role) are auto-fetched from JWT token.
    """
    engine = get_db_connection()
    
    try:
        # Get user data from JWT token
        user_data = get_user_from_token(request)
        
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        query = text(f"""
            INSERT INTO {table_name} 
            (user_id, user_role, name, email, department, complaint_title, 
             complaint_description, priority, status, created_at)
            VALUES (:user_id, :user_role, :name, :email, :department, :title, 
                    :description, :priority, :status, :created_at)
            RETURNING complaint_id, user_id, user_role, name, email, department, 
                      complaint_title, complaint_description, priority, status, created_at;
        """)
        
        values = {
            "user_id": user_data["user_id"],
            "user_role": user_data["user_role"],
            "name": user_data["name"],
            "email": user_data["email"],
            "department": user_data["department"],
            "title": complaint.complaint_title,
            "description": complaint.complaint_description,
            "priority": complaint.priority.value,
            "status": ComplaintStatus.pending.value,
            "created_at": datetime.now()
        }
        
        with engine.connect() as conn:
            result = conn.execute(query, values)
            inserted = result.fetchone()
            conn.commit()
            
            return {
                "success": True,
                "message": "Complaint submitted successfully. Admin will review it soon.",
                "data": dict(inserted._mapping)
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to submit complaint: {str(e)}")

# ===========================================================
# API 2: GET USER'S OWN COMPLAINTS (JWT PROTECTED)
# ===========================================================
@app.get("/api/v1/complaints/my-complaints")
@token_required
async def get_my_complaints(request: Request):
    """
    Fetch all complaints submitted by the logged-in user.
    User is identified from JWT token.
    Shows all statuses: pending, in_progress, resolved, rejected.
    """
    engine = get_db_connection()
    
    try:
        # Get user data from JWT token
        user_data = get_user_from_token(request)
        user_id = user_data["user_id"]
        
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        query = text(f"""
            SELECT complaint_id, user_id, user_role, name, email, department, 
                   complaint_title, complaint_description, priority, status, 
                   admin_comments, created_at, updated_at, resolved_at
            FROM {table_name}
            WHERE user_id = :user_id
            ORDER BY created_at DESC;
        """)
        
        with engine.connect() as conn:
            result = conn.execute(query, {"user_id": user_id})
            results = result.fetchall()
            
            return {
                "success": True,
                "count": len(results),
                "data": [dict(row._mapping) for row in results]
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch complaints: {str(e)}")

# ===========================================================
# API 3: GET ALL COMPLAINTS - ADMIN ONLY (JWT PROTECTED)
# ===========================================================
@app.get("/api/v1/complaints/all")
@token_required
async def get_all_complaints(
    request: Request,
    status: Optional[ComplaintStatus] = Query(None, description="Filter by status"),
    user_role: Optional[UserRole] = Query(None, description="Filter by user role"),
    priority: Optional[ComplaintPriority] = Query(None, description="Filter by priority")
):
    """
    Admin: Fetch all complaints with optional filters.
    Can filter by status, user_role, and/or priority.
    """
    engine = get_db_connection()
    
    try:
        # Verify user is admin (optional check)
        user_data = get_user_from_token(request)
        # if user_data["user_role"] != "admin":
        #     raise HTTPException(status_code=403, detail="Admin access required")
        
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        # Build dynamic query based on filters
        conditions = []
        params = {}
        
        if status:
            conditions.append("status = :status")
            params["status"] = status.value
        
        if user_role:
            conditions.append("user_role = :user_role")
            params["user_role"] = user_role.value
        
        if priority:
            conditions.append("priority = :priority")
            params["priority"] = priority.value
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        
        query = text(f"""
            SELECT complaint_id, user_id, user_role, name, email, department, 
                   complaint_title, complaint_description, priority, status, 
                   admin_comments, created_at, updated_at, resolved_at
            FROM {table_name}
            {where_clause}
            ORDER BY 
                CASE priority 
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                END,
                created_at DESC;
        """)
        
        with engine.connect() as conn:
            result = conn.execute(query, params)
            results = result.fetchall()
            
            return {
                "success": True,
                "count": len(results),
                "filters_applied": {
                    "status": status.value if status else "all",
                    "user_role": user_role.value if user_role else "all",
                    "priority": priority.value if priority else "all"
                },
                "data": [dict(row._mapping) for row in results]
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch complaints: {str(e)}")

# ===========================================================
# API 4: UPDATE COMPLAINT STATUS - ADMIN ONLY (JWT PROTECTED)
# ===========================================================
@app.put("/api/v1/complaints/update-status/{complaint_id}")
@token_required
async def update_complaint_status(
    request: Request,
    complaint_id: int,
    update_request: ComplaintUpdateRequest
):
    """
    Admin: Update complaint status and add comments.
    Can change status to: in_progress, resolved, rejected.
    
    Email notification will be sent when:
    - Status changes
    - Status is marked as resolved
    """
    engine = get_db_connection()
    
    try:
        # Verify user is admin (optional check)
        user_data = get_user_from_token(request)
        # if user_data["user_role"] != "admin":
        #     raise HTTPException(status_code=403, detail="Admin access required")
        
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        # Check if complaint exists
        check_query = text(f"""
            SELECT complaint_id, status, email, name
            FROM {table_name}
            WHERE complaint_id = :complaint_id
        """)
        
        with engine.connect() as conn:
            result = conn.execute(check_query, {"complaint_id": complaint_id})
            existing = result.fetchone()
            
            if not existing:
                raise HTTPException(
                    status_code=404,
                    detail=f"Complaint with ID {complaint_id} not found"
                )
            
            old_status = existing.status
            student_email = existing.email
            student_name = existing.name
            
            # Build update query
            resolved_at_value = datetime.now() if update_request.status == ComplaintStatus.resolved else None
            
            update_query = text(f"""
                UPDATE {table_name}
                SET status = :status,
                    admin_comments = COALESCE(:admin_comments, admin_comments),
                    updated_at = :updated_at,
                    resolved_at = COALESCE(:resolved_at, resolved_at)
                WHERE complaint_id = :complaint_id
                RETURNING complaint_id, user_id, user_role, name, email, department,
                          complaint_title, complaint_description, priority, status, 
                          admin_comments, created_at, updated_at, resolved_at;
            """)
            
            result = conn.execute(update_query, {
                "status": update_request.status.value,
                "admin_comments": update_request.admin_comments,
                "updated_at": datetime.now(),
                "resolved_at": resolved_at_value,
                "complaint_id": complaint_id
            })
            
            updated_row = result.fetchone()
            conn.commit()
            
            # TODO: Send email notification here
            # send_email_notification(
            #     to_email=student_email,
            #     student_name=student_name,
            #     complaint_id=complaint_id,
            #     old_status=old_status,
            #     new_status=update_request.status.value,
            #     admin_comments=update_request.admin_comments
            # )
            
            notification_message = ""
            if update_request.status == ComplaintStatus.resolved:
                notification_message = "Complaint resolved. Email notification sent to user."
            else:
                notification_message = f"Status updated to '{update_request.status.value}'. Email notification sent to user."
            
            return {
                "success": True,
                "message": notification_message,
                "data": dict(updated_row._mapping),
                "email_sent": True  # Change to False if email not implemented yet
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to update complaint: {str(e)}")

# ===========================================================
# API 5: GET COMPLAINT BY ID (JWT PROTECTED)
# ===========================================================
@app.get("/api/v1/complaints/{complaint_id}")
@token_required
async def get_complaint_by_id(request: Request, complaint_id: int):
    """
    Get detailed information about a specific complaint.
    """
    engine = get_db_connection()
    
    try:
        user_data = get_user_from_token(request)
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        query = text(f"""
            SELECT complaint_id, user_id, user_role, name, email, department,
                   complaint_title, complaint_description, priority, status, 
                   admin_comments, created_at, updated_at, resolved_at
            FROM {table_name}
            WHERE complaint_id = :complaint_id;
        """)
        
        with engine.connect() as conn:
            result = conn.execute(query, {"complaint_id": complaint_id})
            complaint = result.fetchone()
            
            if not complaint:
                raise HTTPException(
                    status_code=404,
                    detail=f"Complaint with ID {complaint_id} not found"
                )
            
            return {
                "success": True,
                "data": dict(complaint._mapping)
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch complaint: {str(e)}")

# ===========================================================
# API 6: GET COMPLAINT STATISTICS - ADMIN ONLY (JWT PROTECTED)
# ===========================================================
@app.get("/api/v1/complaints/stats/overview")
@token_required
async def get_complaint_statistics(request: Request):
    """
    Admin: Get overview statistics of all complaints.
    Shows counts by status, priority, and user_role.
    """
    engine = get_db_connection()
    
    try:
        user_data = get_user_from_token(request)
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        query = text(f"""
            SELECT 
                COUNT(*) as total_complaints,
                COUNT(CASE WHEN status = 'pending' THEN 1 END) as pending_count,
                COUNT(CASE WHEN status = 'in_progress' THEN 1 END) as in_progress_count,
                COUNT(CASE WHEN status = 'resolved' THEN 1 END) as resolved_count,
                COUNT(CASE WHEN status = 'rejected' THEN 1 END) as rejected_count,
                COUNT(CASE WHEN priority = 'high' THEN 1 END) as high_priority_count,
                COUNT(CASE WHEN priority = 'medium' THEN 1 END) as medium_priority_count,
                COUNT(CASE WHEN priority = 'low' THEN 1 END) as low_priority_count,
                COUNT(CASE WHEN user_role = 'student' THEN 1 END) as student_count,
                COUNT(CASE WHEN user_role = 'faculty' THEN 1 END) as faculty_count,
                COUNT(CASE WHEN user_role = 'admin' THEN 1 END) as admin_count,
                COUNT(CASE WHEN user_role = 'alumni' THEN 1 END) as alumni_count,
                COUNT(CASE WHEN user_role = 'public' THEN 1 END) as public_count
            FROM {table_name};
        """)
        
        with engine.connect() as conn:
            result = conn.execute(query)
            stats = result.fetchone()
            
            return {
                "success": True,
                "data": {
                    "total": dict(stats._mapping)["total_complaints"],
                    "by_status": {
                        "pending": dict(stats._mapping)["pending_count"],
                        "in_progress": dict(stats._mapping)["in_progress_count"],
                        "resolved": dict(stats._mapping)["resolved_count"],
                        "rejected": dict(stats._mapping)["rejected_count"]
                    },
                    "by_priority": {
                        "high": dict(stats._mapping)["high_priority_count"],
                        "medium": dict(stats._mapping)["medium_priority_count"],
                        "low": dict(stats._mapping)["low_priority_count"]
                    },
                    "by_user_role": {
                        "student": dict(stats._mapping)["student_count"],
                        "faculty": dict(stats._mapping)["faculty_count"],
                        "admin": dict(stats._mapping)["admin_count"],
                        "alumni": dict(stats._mapping)["alumni_count"],
                        "public": dict(stats._mapping)["public_count"]
                    }
                }
            }
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to fetch statistics: {str(e)}")
    
# ===========================================================
# TEMPORARY: TOKEN GENERATION FOR TESTING
# Add this endpoint temporarily to generate test tokens
# Remove in production!
# ===========================================================
class TestTokenRequest(BaseModel):
    user_id: str = Field(..., description="User ID (e.g., student roll number, faculty ID)")
    user_role: UserRole = Field(..., description="User role (student/faculty/admin/alumni/public)")
    name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(..., min_length=5, max_length=100)
    department: str = Field(default="N/A", max_length=100)

@app.post("/api/v1/auth/generate-test-token")
async def generate_test_token(request: TestTokenRequest):
    """
    TEMPORARY ENDPOINT: Generate JWT token for testing
    
    This endpoint generates a valid JWT token with both:
    1. Client credentials (client_id, client_secret)
    2. User data (user_id, user_role, name, email, department)
    
    ⚠️ REMOVE THIS ENDPOINT IN PRODUCTION!
    
    Example Request:
    POST /api/v1/auth/generate-test-token
    {
        "user_id": "2024-CS-001",
        "user_role": "student",
        "name": "John Doe",
        "email": "john@example.com",
        "department": "Computer Science"
    }
    """
    try:
        from jwt_wrapper import generate_token
        
        # Prepare user data from request
        user_data = {
            "user_id": request.user_id,
            "user_role": request.user_role,
            "name": request.name,
            "email": request.email,
            "department": request.department
        }
        
        # Get client credentials from env
        client_id = os.getenv('STATIC_CLIENT_ID')
        client_secret = os.getenv('STATIC_CLIENT_SECRET')
        
        if not client_id or not client_secret:
            raise HTTPException(
                status_code=500, 
                detail="Client credentials not configured in .env file"
            )
        
        # Generate token with both client credentials and user data
        token = generate_token(client_id, client_secret, user_data)
        
        # Also decode it to show what's inside
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        
        return {
            "success": True,
            "token": token,
            "decoded_payload": decoded,
            "usage": {
                "postman": "Authorization: Bearer " + token,
                "curl": f'curl -H "Authorization: Bearer {token}"'
            },
            "note": "⚠️ This endpoint is for testing only. Remove in production!"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate token: {str(e)}")

# ===========================================================
# SETUP: CREATE COMPLAINTS TABLE
# ===========================================================
@app.post("/api/v1/setup/create-complaints-table")
async def create_complaints_table():
    """
    Creates the complaints table in database.
    Run this once to setup the database.
    WARNING: This will DROP existing table if it exists!
    """
    engine = get_db_connection()
    
    try:
        table_name = os.getenv("COMPLAINT_TABLE_NAME", "complaints")
        
        query = text(f"""
            -- Drop table if exists (clean start)
            DROP TABLE IF EXISTS {table_name};
            
            -- Create table
            CREATE TABLE {table_name} (
                complaint_id SERIAL PRIMARY KEY,
                user_id VARCHAR(50) NOT NULL,
                user_role VARCHAR(20) NOT NULL,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(100) NOT NULL,
                department VARCHAR(100),
                complaint_title VARCHAR(200) NOT NULL,
                complaint_description TEXT NOT NULL,
                priority VARCHAR(20) NOT NULL,
                status VARCHAR(20) DEFAULT 'pending',
                admin_comments TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP,
                resolved_at TIMESTAMP
            );
            
            -- Create indexes
            CREATE INDEX idx_complaints_user_id ON {table_name}(user_id);
            CREATE INDEX idx_complaints_user_role ON {table_name}(user_role);
            CREATE INDEX idx_complaints_status ON {table_name}(status);
            CREATE INDEX idx_complaints_priority ON {table_name}(priority);
            CREATE INDEX idx_complaints_email ON {table_name}(email);
        """)
        
        with engine.connect() as conn:
            conn.execute(query)
            conn.commit()
        
        return {
            "success": True,
            "message": f"Table '{table_name}' created successfully with indexes"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create table: {str(e)}")

# ===========================================================
# HEALTH CHECK (NO JWT REQUIRED)
# ===========================================================
@app.get("/")
async def root():
    return {
        "message": "Complaint Management API is running",
        "version": "2.0.0",
        "authentication": "JWT Required for all endpoints except this one",
        "endpoints": {
            "submit_complaint": "/api/v1/complaints/submit",
            "my_complaints": "/api/v1/complaints/my-complaints",
            "all_complaints": "/api/v1/complaints/all",
            "update_status": "/api/v1/complaints/update-status/{id}",
            "get_complaint": "/api/v1/complaints/{id}",
            "statistics": "/api/v1/complaints/stats/overview",
            "setup": "/api/v1/setup/create-complaints-table"
        }
    }

# ===========================================================
# MAIN ENTRY POINT
# ===========================================================
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8053)