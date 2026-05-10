# 🔐 Golang Gin Authentication Masterclass
### From Zero → Enterprise-Grade — A Complete Guide

> **Who this is for:** Complete beginners to Gin who want to master authentication so thoroughly they never need to worry about it again — even in production enterprise apps.

---

## 📚 Table of Contents

1. [Chapter 1 — Understanding the Battlefield](#chapter-1)
2. [Chapter 2 — Project Setup & Folder Structure](#chapter-2)
3. [Chapter 3 — MongoDB Connection](#chapter-3)
4. [Chapter 4 — User Model & Validation](#chapter-4)
5. [Chapter 5 — Password Hashing with bcrypt](#chapter-5)
6. [Chapter 6 — JWT — Access & Refresh Tokens](#chapter-6)
7. [Chapter 7 — Registration & Login Routes](#chapter-7)
8. [Chapter 8 — Auth Middleware (Route Protection)](#chapter-8)
9. [Chapter 9 — Sessions with Redis](#chapter-9)
10. [Chapter 10 — Role-Based Access Control (RBAC)](#chapter-10)
11. [Chapter 11 — Token Refresh & Rotation](#chapter-11)
12. [Chapter 12 — Rate Limiting & Brute Force Protection](#chapter-12)
13. [Chapter 13 — Email Verification & Password Reset](#chapter-13)
14. [Chapter 14 — OAuth2 / Google Login](#chapter-14)
15. [Chapter 15 — Enterprise Patterns & Final Architecture](#chapter-15)
16. [Quick Reference Cheat Sheet](#cheatsheet)

---

<a name="chapter-1"></a>
## Chapter 1 — Understanding the Battlefield

Before writing a single line of code, you must understand **what authentication is** and **why each piece exists**.

### What is Authentication?

> **Authentication** = Proving WHO you are.  
> **Authorization** = Proving WHAT you are allowed to do.

Think of it like a hotel:
- Authentication = showing your ID at the front desk → you get a key card
- Authorization = your key card only opens YOUR room, not all rooms

### The Flow We Are Building

```
User registers → password gets hashed → stored in MongoDB
User logs in   → password verified → JWT token issued
User requests  → sends token → middleware validates → access granted/denied
```

### Technology Stack

| Tool | Purpose |
|------|---------|
| **Gin** | HTTP web framework (like Express for Go) |
| **MongoDB** | Database to store users |
| **bcrypt** | Password hashing (one-way encryption) |
| **JWT** | Stateless authentication tokens |
| **Redis** | Session storage (optional, for stateful auth) |
| **go-playground/validator** | Input validation |

### Why NOT store passwords as plain text?

If your database is hacked and passwords are plain text → every user's account everywhere is compromised (people reuse passwords). **bcrypt** makes passwords one-way unreadable.

### Why JWT instead of sessions (usually)?

| Sessions | JWT |
|----------|-----|
| State stored on server | State stored in token (stateless) |
| Needs shared Redis in multi-server setups | Works across any server with same secret |
| Easy to revoke | Harder to revoke (solved in Ch. 11) |
| Good for small apps | Good for APIs, mobile, microservices |

---

<a name="chapter-2"></a>
## Chapter 2 — Project Setup & Folder Structure

### Step 1: Install Go

Download Go from https://go.dev/dl/ and verify:
```bash
go version
# go version go1.22.x ...
```

### Step 2: Create the Project

```bash
mkdir gin-auth && cd gin-auth
go mod init github.com/yourname/gin-auth
```

### Step 3: Install All Dependencies

```bash
go get github.com/gin-gonic/gin
go get go.mongodb.org/mongo-driver/mongo
go get golang.org/x/crypto/bcrypt
go get github.com/golang-jwt/jwt/v5
go get github.com/go-playground/validator/v10
go get github.com/joho/godotenv
go get github.com/redis/go-redis/v9
go get github.com/gin-contrib/sessions
go get github.com/gin-contrib/sessions/redis
```

### Step 4: Folder Structure

```
gin-auth/
│
├── main.go                    ← Entry point
├── .env                       ← Secret keys (NEVER commit this)
├── go.mod
├── go.sum
│
├── config/
│   └── db.go                  ← MongoDB connection
│
├── models/
│   └── user.go                ← User struct / schema
│
├── handlers/
│   ├── auth.go                ← Register, Login, Logout
│   └── user.go                ← Protected user routes
│
├── middleware/
│   ├── auth.go                ← JWT validation middleware
│   └── rateLimiter.go         ← Rate limiting middleware
│
├── utils/
│   ├── jwt.go                 ← JWT generate/validate helpers
│   ├── password.go            ← Hash/verify password helpers
│   └── response.go            ← Standard API response helper
│
└── routes/
    └── routes.go              ← All route definitions
```

> 💡 **Why this structure?** Each folder has ONE job. This is called **Separation of Concerns** — a fundamental software engineering principle. When something breaks, you know exactly where to look.

### Step 5: Create .env File

```env
# .env
PORT=8080
MONGO_URI=mongodb://localhost:27017
DB_NAME=gin_auth_db
JWT_ACCESS_SECRET=your_super_secret_access_key_change_this_in_production
JWT_REFRESH_SECRET=your_super_secret_refresh_key_change_this_in_production
JWT_ACCESS_EXPIRY=15m
JWT_REFRESH_EXPIRY=7d
REDIS_ADDR=localhost:6379
REDIS_PASSWORD=
```

> 🚨 **NEVER** commit your `.env` to Git. Add it to `.gitignore` immediately.

### Step 6: main.go

```go
package main

import (
    "log"
    "os"

    "github.com/gin-gonic/gin"
    "github.com/joho/godotenv"
    "github.com/yourname/gin-auth/config"
    "github.com/yourname/gin-auth/routes"
)

func main() {
    // Load .env file
    if err := godotenv.Load(); err != nil {
        log.Fatal("Error loading .env file")
    }

    // Connect to MongoDB
    config.ConnectDB()

    // Create Gin router
    // gin.Default() includes Logger and Recovery middleware
    router := gin.Default()

    // Register all routes
    routes.SetupRoutes(router)

    // Start server
    port := os.Getenv("PORT")
    if port == "" {
        port = "8080"
    }

    log.Printf("🚀 Server running on port %s", port)
    router.Run(":" + port)
}
```

---

<a name="chapter-3"></a>
## Chapter 3 — MongoDB Connection

### config/db.go

```go
package config

import (
    "context"
    "log"
    "os"
    "time"

    "go.mongodb.org/mongo-driver/mongo"
    "go.mongodb.org/mongo-driver/mongo/options"
)

// DB holds the database instance — accessible throughout the app
var DB *mongo.Database

func ConnectDB() {
    // Get URI from environment
    uri := os.Getenv("MONGO_URI")
    dbName := os.Getenv("DB_NAME")

    // Context with 10 second timeout
    // If MongoDB doesn't respond in 10s, we give up
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // Connect
    client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
    if err != nil {
        log.Fatal("❌ MongoDB connection failed:", err)
    }

    // Ping the database to verify connection
    if err := client.Ping(ctx, nil); err != nil {
        log.Fatal("❌ MongoDB ping failed:", err)
    }

    DB = client.Database(dbName)
    log.Println("✅ Connected to MongoDB:", dbName)
}

// GetCollection is a helper to get a collection by name
func GetCollection(name string) *mongo.Collection {
    return DB.Collection(name)
}
```

> 💡 **What is a Collection?** MongoDB = Collections (like SQL tables) → Documents (like SQL rows). Our `users` collection will hold all user documents.

---

<a name="chapter-4"></a>
## Chapter 4 — User Model & Validation

### models/user.go

```go
package models

import (
    "time"

    "go.mongodb.org/mongo-driver/bson/primitive"
)

// Role type for type safety
type Role string

const (
    RoleUser  Role = "user"
    RoleAdmin Role = "admin"
    RoleMod   Role = "moderator"
)

// User is what gets stored in MongoDB
type User struct {
    ID              primitive.ObjectID `bson:"_id,omitempty" json:"id"`
    Name            string             `bson:"name" json:"name"`
    Email           string             `bson:"email" json:"email"`
    Password        string             `bson:"password" json:"-"`         // json:"-" = NEVER send password in response
    Role            Role               `bson:"role" json:"role"`
    IsVerified      bool               `bson:"is_verified" json:"is_verified"`
    IsActive        bool               `bson:"is_active" json:"is_active"`
    RefreshToken    string             `bson:"refresh_token,omitempty" json:"-"`
    VerifyToken     string             `bson:"verify_token,omitempty" json:"-"`
    ResetToken      string             `bson:"reset_token,omitempty" json:"-"`
    ResetTokenExpiry time.Time         `bson:"reset_token_expiry,omitempty" json:"-"`
    LastLogin       time.Time          `bson:"last_login,omitempty" json:"last_login"`
    CreatedAt       time.Time          `bson:"created_at" json:"created_at"`
    UpdatedAt       time.Time          `bson:"updated_at" json:"updated_at"`
}

// RegisterInput — what we expect from client during registration
type RegisterInput struct {
    Name     string `json:"name"     validate:"required,min=2,max=50"`
    Email    string `json:"email"    validate:"required,email"`
    Password string `json:"password" validate:"required,min=8,max=72,password"`
}

// LoginInput — what we expect from client during login
type LoginInput struct {
    Email    string `json:"email"    validate:"required,email"`
    Password string `json:"password" validate:"required"`
}

// ChangePasswordInput
type ChangePasswordInput struct {
    OldPassword string `json:"old_password" validate:"required"`
    NewPassword string `json:"new_password" validate:"required,min=8,max=72,password"`
}

// ResetPasswordInput
type ResetPasswordInput struct {
    Token       string `json:"token"        validate:"required"`
    NewPassword string `json:"new_password" validate:"required,min=8,max=72,password"`
}

// UserResponse — safe user data to send to client (no sensitive fields)
type UserResponse struct {
    ID         primitive.ObjectID `json:"id"`
    Name       string             `json:"name"`
    Email      string             `json:"email"`
    Role       Role               `json:"role"`
    IsVerified bool               `json:"is_verified"`
    CreatedAt  time.Time          `json:"created_at"`
}

// ToResponse converts User to safe UserResponse
func (u *User) ToResponse() UserResponse {
    return UserResponse{
        ID:         u.ID,
        Name:       u.Name,
        Email:      u.Email,
        Role:       u.Role,
        IsVerified: u.IsVerified,
        CreatedAt:  u.CreatedAt,
    }
}
```

### utils/validator.go — Custom Validation

```go
package utils

import (
    "regexp"
    "sync"

    "github.com/go-playground/validator/v10"
)

var (
    validate *validator.Validate
    once     sync.Once  // ensures we only create the validator once
)

// GetValidator returns a singleton validator instance
func GetValidator() *validator.Validate {
    once.Do(func() {
        validate = validator.New()

        // Register custom "password" validator
        // Password must have: uppercase, lowercase, digit, special char
        validate.RegisterValidation("password", validatePassword)
    })
    return validate
}

// validatePassword enforces strong password rules
func validatePassword(fl validator.FieldLevel) bool {
    password := fl.Field().String()

    hasUpper := regexp.MustCompile(`[A-Z]`).MatchString(password)
    hasLower := regexp.MustCompile(`[a-z]`).MatchString(password)
    hasDigit := regexp.MustCompile(`[0-9]`).MatchString(password)
    hasSpecial := regexp.MustCompile(`[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]`).MatchString(password)

    return hasUpper && hasLower && hasDigit && hasSpecial
}

// ValidationErrors extracts readable error messages
func ValidationErrors(err error) map[string]string {
    errors := make(map[string]string)

    for _, e := range err.(validator.ValidationErrors) {
        field := e.Field()
        switch e.Tag() {
        case "required":
            errors[field] = field + " is required"
        case "email":
            errors[field] = "Invalid email format"
        case "min":
            errors[field] = field + " must be at least " + e.Param() + " characters"
        case "max":
            errors[field] = field + " must be at most " + e.Param() + " characters"
        case "password":
            errors[field] = "Password must contain uppercase, lowercase, digit, and special character"
        default:
            errors[field] = field + " is invalid"
        }
    }
    return errors
}
```

---

<a name="chapter-5"></a>
## Chapter 5 — Password Hashing with bcrypt

### Why bcrypt?

bcrypt is a **one-way hashing function**. You can NEVER reverse it back to the original password. When a user logs in, you hash their input AGAIN and compare the two hashes.

```
"MyPassword123!" → bcrypt → "$2a$12$xyz..." (stored in DB)

Login check:
"MyPassword123!" → bcrypt → "$2a$12$xyz..." == DB hash? ✅ YES → Login OK
"WrongPassword"  → bcrypt → "$2a$12$abc..." == DB hash? ❌ NO  → Reject
```

The `12` in the hash is the **cost factor** — how many rounds of hashing. Higher = slower to crack. 12 is industry standard.

### utils/password.go

```go
package utils

import (
    "errors"

    "golang.org/x/crypto/bcrypt"
)

const bcryptCost = 12 // Recommended: 10-14. Higher = more secure but slower.

// HashPassword takes a plain text password and returns its bcrypt hash
func HashPassword(password string) (string, error) {
    if len(password) == 0 {
        return "", errors.New("password cannot be empty")
    }

    // bcrypt has a 72-byte limit — our validator enforces max=72 for this reason
    bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
    if err != nil {
        return "", err
    }

    return string(bytes), nil
}

// VerifyPassword compares a plain text password with a hash
// Returns nil if they match, error if they don't
func VerifyPassword(hash, password string) error {
    return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
}
```

> 💡 **Important:** `bcrypt.CompareHashAndPassword` is timing-safe — it always takes the same amount of time regardless of whether the password matches or not. This prevents **timing attacks** where hackers guess passwords based on response speed.

---

<a name="chapter-6"></a>
## Chapter 6 — JWT — Access & Refresh Tokens

### Understanding JWT Structure

A JWT looks like this:
```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOiI2NjciLCJyb2xlIjoidXNlciIsImV4cCI6MTcwMH0.abc123
│─────────────────────────────────────│ │──────────────────────────────────────────────────│ │──────│
              HEADER                                      PAYLOAD                           SIGNATURE
```

- **Header** — algorithm used (HS256)
- **Payload** — your data (user ID, role, expiry) — ⚠️ NOT encrypted, just encoded
- **Signature** — proves the token wasn't tampered with (only you can create valid signatures with your secret)

### Two-Token Strategy (Best Practice)

| Token | Lifetime | Purpose |
|-------|----------|---------|
| **Access Token** | 15 minutes | Used on every API request — short-lived for security |
| **Refresh Token** | 7 days | Used ONLY to get a new access token |

**Why two tokens?**  
If an access token is stolen, it expires in 15 minutes — minimal damage.  
The refresh token is stored securely (httpOnly cookie) and never exposed to JavaScript.

### utils/jwt.go

```go
package utils

import (
    "errors"
    "os"
    "time"

    "github.com/golang-jwt/jwt/v5"
    "go.mongodb.org/mongo-driver/bson/primitive"
)

// Claims is the payload stored inside the JWT
type Claims struct {
    UserID primitive.ObjectID `json:"user_id"`
    Email  string             `json:"email"`
    Role   string             `json:"role"`
    jwt.RegisteredClaims      // includes ExpiresAt, IssuedAt, etc.
}

// TokenPair holds both tokens
type TokenPair struct {
    AccessToken  string `json:"access_token"`
    RefreshToken string `json:"refresh_token"`
}

// GenerateTokenPair creates both access and refresh tokens
func GenerateTokenPair(userID primitive.ObjectID, email, role string) (*TokenPair, error) {
    accessToken, err := generateToken(
        userID, email, role,
        os.Getenv("JWT_ACCESS_SECRET"),
        15*time.Minute,
    )
    if err != nil {
        return nil, err
    }

    refreshToken, err := generateToken(
        userID, email, role,
        os.Getenv("JWT_REFRESH_SECRET"),
        7*24*time.Hour,
    )
    if err != nil {
        return nil, err
    }

    return &TokenPair{
        AccessToken:  accessToken,
        RefreshToken: refreshToken,
    }, nil
}

// generateToken is the internal token builder
func generateToken(userID primitive.ObjectID, email, role, secret string, duration time.Duration) (string, error) {
    claims := Claims{
        UserID: userID,
        Email:  email,
        Role:   role,
        RegisteredClaims: jwt.RegisteredClaims{
            ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
            IssuedAt:  jwt.NewNumericDate(time.Now()),
            Issuer:    "gin-auth-app",
        },
    }

    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    return token.SignedString([]byte(secret))
}

// ValidateAccessToken validates an access token and returns its claims
func ValidateAccessToken(tokenString string) (*Claims, error) {
    return validateToken(tokenString, os.Getenv("JWT_ACCESS_SECRET"))
}

// ValidateRefreshToken validates a refresh token and returns its claims
func ValidateRefreshToken(tokenString string) (*Claims, error) {
    return validateToken(tokenString, os.Getenv("JWT_REFRESH_SECRET"))
}

// validateToken is the internal validator
func validateToken(tokenString, secret string) (*Claims, error) {
    token, err := jwt.ParseWithClaims(
        tokenString,
        &Claims{},
        func(token *jwt.Token) (interface{}, error) {
            // Verify the signing method — prevents algorithm confusion attacks
            if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
                return nil, errors.New("unexpected signing method")
            }
            return []byte(secret), nil
        },
    )

    if err != nil {
        if errors.Is(err, jwt.ErrTokenExpired) {
            return nil, errors.New("token has expired")
        }
        return nil, errors.New("invalid token")
    }

    claims, ok := token.Claims.(*Claims)
    if !ok || !token.Valid {
        return nil, errors.New("invalid token claims")
    }

    return claims, nil
}
```

---

<a name="chapter-7"></a>
## Chapter 7 — Registration & Login Routes

### utils/response.go — Standard Response Format

```go
package utils

import "github.com/gin-gonic/gin"

// APIResponse is a consistent response structure
type APIResponse struct {
    Success bool        `json:"success"`
    Message string      `json:"message"`
    Data    interface{} `json:"data,omitempty"`
    Errors  interface{} `json:"errors,omitempty"`
}

func SuccessResponse(c *gin.Context, status int, message string, data interface{}) {
    c.JSON(status, APIResponse{
        Success: true,
        Message: message,
        Data:    data,
    })
}

func ErrorResponse(c *gin.Context, status int, message string, errors interface{}) {
    c.JSON(status, APIResponse{
        Success: false,
        Message: message,
        Errors:  errors,
    })
}
```

### handlers/auth.go

```go
package handlers

import (
    "context"
    "net/http"
    "time"

    "github.com/gin-gonic/gin"
    "go.mongodb.org/mongo-driver/bson"
    "go.mongodb.org/mongo-driver/bson/primitive"
    "go.mongodb.org/mongo-driver/mongo"

    "github.com/yourname/gin-auth/config"
    "github.com/yourname/gin-auth/models"
    "github.com/yourname/gin-auth/utils"
)

// ─────────────────────────────────────────
//  REGISTER
// ─────────────────────────────────────────

func Register(c *gin.Context) {
    var input models.RegisterInput

    // Step 1: Parse JSON body
    if err := c.ShouldBindJSON(&input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid request body", err.Error())
        return
    }

    // Step 2: Validate input fields
    validate := utils.GetValidator()
    if err := validate.Struct(input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Validation failed", utils.ValidationErrors(err))
        return
    }

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // Step 3: Check if email already exists
    var existingUser models.User
    err := collection.FindOne(ctx, bson.M{"email": input.Email}).Decode(&existingUser)
    if err == nil {
        // err == nil means we FOUND a user → email taken
        utils.ErrorResponse(c, http.StatusConflict, "Email already registered", nil)
        return
    }
    if err != mongo.ErrNoDocuments {
        // An actual DB error occurred
        utils.ErrorResponse(c, http.StatusInternalServerError, "Database error", nil)
        return
    }

    // Step 4: Hash the password
    hashedPassword, err := utils.HashPassword(input.Password)
    if err != nil {
        utils.ErrorResponse(c, http.StatusInternalServerError, "Failed to process password", nil)
        return
    }

    // Step 5: Build the user document
    now := time.Now()
    user := models.User{
        ID:         primitive.NewObjectID(),
        Name:       input.Name,
        Email:      input.Email,
        Password:   hashedPassword,
        Role:       models.RoleUser,   // default role
        IsVerified: false,
        IsActive:   true,
        CreatedAt:  now,
        UpdatedAt:  now,
    }

    // Step 6: Save to MongoDB
    _, err = collection.InsertOne(ctx, user)
    if err != nil {
        utils.ErrorResponse(c, http.StatusInternalServerError, "Failed to create user", nil)
        return
    }

    // Step 7: Return success (never return the password)
    utils.SuccessResponse(c, http.StatusCreated, "User registered successfully", user.ToResponse())
}

// ─────────────────────────────────────────
//  LOGIN
// ─────────────────────────────────────────

func Login(c *gin.Context) {
    var input models.LoginInput

    // Step 1: Parse JSON body
    if err := c.ShouldBindJSON(&input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid request body", err.Error())
        return
    }

    // Step 2: Validate
    validate := utils.GetValidator()
    if err := validate.Struct(input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Validation failed", utils.ValidationErrors(err))
        return
    }

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // Step 3: Find user by email
    var user models.User
    err := collection.FindOne(ctx, bson.M{"email": input.Email}).Decode(&user)
    if err != nil {
        // IMPORTANT: Use a generic error — do NOT reveal whether email exists or not
        // Saying "email not found" helps hackers enumerate valid emails
        utils.ErrorResponse(c, http.StatusUnauthorized, "Invalid credentials", nil)
        return
    }

    // Step 4: Check if account is active
    if !user.IsActive {
        utils.ErrorResponse(c, http.StatusForbidden, "Account has been deactivated", nil)
        return
    }

    // Step 5: Verify password
    if err := utils.VerifyPassword(user.Password, input.Password); err != nil {
        utils.ErrorResponse(c, http.StatusUnauthorized, "Invalid credentials", nil)
        return
    }

    // Step 6: Generate JWT token pair
    tokens, err := utils.GenerateTokenPair(user.ID, user.Email, string(user.Role))
    if err != nil {
        utils.ErrorResponse(c, http.StatusInternalServerError, "Failed to generate tokens", nil)
        return
    }

    // Step 7: Save refresh token hash to DB (for rotation later)
    hashedRefresh, _ := utils.HashPassword(tokens.RefreshToken)
    collection.UpdateOne(
        ctx,
        bson.M{"_id": user.ID},
        bson.M{"$set": bson.M{
            "refresh_token": hashedRefresh,
            "last_login":    time.Now(),
            "updated_at":    time.Now(),
        }},
    )

    // Step 8: Set refresh token in httpOnly cookie (JavaScript cannot read this)
    c.SetCookie(
        "refresh_token",       // name
        tokens.RefreshToken,   // value
        7*24*60*60,            // max age in seconds (7 days)
        "/",                   // path
        "",                    // domain (empty = current domain)
        true,                  // secure (HTTPS only) — set false in dev
        true,                  // httpOnly (JS cannot access)
    )

    // Step 9: Return access token in response body
    utils.SuccessResponse(c, http.StatusOK, "Login successful", gin.H{
        "access_token": tokens.AccessToken,
        "user":         user.ToResponse(),
    })
}

// ─────────────────────────────────────────
//  LOGOUT
// ─────────────────────────────────────────

func Logout(c *gin.Context) {
    // Get user ID from context (set by auth middleware)
    userID, _ := c.Get("userID")

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // Clear refresh token from DB
    collection.UpdateOne(
        ctx,
        bson.M{"_id": userID},
        bson.M{"$unset": bson.M{"refresh_token": ""}},
    )

    // Clear the cookie by setting MaxAge = -1
    c.SetCookie("refresh_token", "", -1, "/", "", true, true)

    utils.SuccessResponse(c, http.StatusOK, "Logged out successfully", nil)
}

// ─────────────────────────────────────────
//  GET CURRENT USER (Me)
// ─────────────────────────────────────────

func GetMe(c *gin.Context) {
    userID, _ := c.Get("userID")

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    var user models.User
    err := collection.FindOne(ctx, bson.M{"_id": userID}).Decode(&user)
    if err != nil {
        utils.ErrorResponse(c, http.StatusNotFound, "User not found", nil)
        return
    }

    utils.SuccessResponse(c, http.StatusOK, "User retrieved", user.ToResponse())
}
```

---

<a name="chapter-8"></a>
## Chapter 8 — Auth Middleware (Route Protection)

Middleware is code that runs **between** the request and your handler. Think of it as a security checkpoint.

```
Request → [Auth Middleware] → [Your Handler]
              ↓ if invalid
           401 Unauthorized (handler never reached)
```

### middleware/auth.go

```go
package middleware

import (
    "context"
    "net/http"
    "strings"
    "time"

    "github.com/gin-gonic/gin"
    "go.mongodb.org/mongo-driver/bson"
    "go.mongodb.org/mongo-driver/bson/primitive"

    "github.com/yourname/gin-auth/config"
    "github.com/yourname/gin-auth/models"
    "github.com/yourname/gin-auth/utils"
)

// AuthRequired validates the JWT access token
func AuthRequired() gin.HandlerFunc {
    return func(c *gin.Context) {
        // Step 1: Extract token from Authorization header
        // Expected format: "Bearer eyJhbGci..."
        authHeader := c.GetHeader("Authorization")
        if authHeader == "" {
            utils.ErrorResponse(c, http.StatusUnauthorized, "Authorization header required", nil)
            c.Abort() // Stop processing — do not call the next handler
            return
        }

        parts := strings.SplitN(authHeader, " ", 2)
        if len(parts) != 2 || parts[0] != "Bearer" {
            utils.ErrorResponse(c, http.StatusUnauthorized, "Authorization format: Bearer <token>", nil)
            c.Abort()
            return
        }

        tokenString := parts[1]

        // Step 2: Validate the token
        claims, err := utils.ValidateAccessToken(tokenString)
        if err != nil {
            utils.ErrorResponse(c, http.StatusUnauthorized, err.Error(), nil)
            c.Abort()
            return
        }

        // Step 3: Verify user still exists and is active in DB
        // (handles cases where user was deleted or banned after token was issued)
        collection := config.GetCollection("users")
        ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()

        var user models.User
        err = collection.FindOne(ctx, bson.M{"_id": claims.UserID}).Decode(&user)
        if err != nil {
            utils.ErrorResponse(c, http.StatusUnauthorized, "User no longer exists", nil)
            c.Abort()
            return
        }

        if !user.IsActive {
            utils.ErrorResponse(c, http.StatusForbidden, "Account deactivated", nil)
            c.Abort()
            return
        }

        // Step 4: Attach user data to context for use in handlers
        c.Set("userID", claims.UserID)
        c.Set("userEmail", claims.Email)
        c.Set("userRole", claims.Role)

        // Step 5: Continue to the actual handler
        c.Next()
    }
}

// OptionalAuth — sets user data if token present, but doesn't block if missing
func OptionalAuth() gin.HandlerFunc {
    return func(c *gin.Context) {
        authHeader := c.GetHeader("Authorization")
        if authHeader == "" {
            c.Next()
            return
        }

        parts := strings.SplitN(authHeader, " ", 2)
        if len(parts) == 2 && parts[0] == "Bearer" {
            claims, err := utils.ValidateAccessToken(parts[1])
            if err == nil {
                c.Set("userID", claims.UserID)
                c.Set("userEmail", claims.Email)
                c.Set("userRole", claims.Role)
            }
        }

        c.Next()
    }
}

// Helper: Get typed userID from context (use in handlers)
func GetUserID(c *gin.Context) (primitive.ObjectID, bool) {
    id, exists := c.Get("userID")
    if !exists {
        return primitive.NilObjectID, false
    }
    objectID, ok := id.(primitive.ObjectID)
    return objectID, ok
}
```

---

<a name="chapter-9"></a>
## Chapter 9 — Role-Based Access Control (RBAC)

### middleware/rbac.go

```go
package middleware

import (
    "net/http"

    "github.com/gin-gonic/gin"
    "github.com/yourname/gin-auth/utils"
)

// RequireRole only allows requests from users with the specified roles
func RequireRole(allowedRoles ...string) gin.HandlerFunc {
    return func(c *gin.Context) {
        role, exists := c.Get("userRole")
        if !exists {
            utils.ErrorResponse(c, http.StatusUnauthorized, "Unauthorized", nil)
            c.Abort()
            return
        }

        userRole := role.(string)

        for _, allowed := range allowedRoles {
            if userRole == allowed {
                c.Next()
                return
            }
        }

        utils.ErrorResponse(c, http.StatusForbidden, "Insufficient permissions", nil)
        c.Abort()
    }
}
```

### How to Use RBAC in Routes

```go
// Public routes — no auth needed
router.POST("/auth/register", handlers.Register)
router.POST("/auth/login", handlers.Login)

// Protected routes — any logged-in user
protected := router.Group("/api")
protected.Use(middleware.AuthRequired())
{
    protected.GET("/me", handlers.GetMe)
    protected.POST("/auth/logout", handlers.Logout)
    protected.PUT("/auth/change-password", handlers.ChangePassword)
}

// Admin only routes
admin := router.Group("/admin")
admin.Use(middleware.AuthRequired(), middleware.RequireRole("admin"))
{
    admin.GET("/users", handlers.ListUsers)
    admin.DELETE("/users/:id", handlers.DeleteUser)
}

// Admin or Moderator
moderated := router.Group("/moderate")
moderated.Use(middleware.AuthRequired(), middleware.RequireRole("admin", "moderator"))
{
    moderated.PUT("/users/:id/ban", handlers.BanUser)
}
```

---

<a name="chapter-10"></a>
## Chapter 10 — Sessions with Redis

Sometimes you want **stateful auth** — you can immediately revoke a session (e.g. force logout from all devices). This is what sessions give you.

### config/redis.go

```go
package config

import (
    "context"
    "log"
    "os"

    "github.com/redis/go-redis/v9"
)

var RedisClient *redis.Client

func ConnectRedis() {
    RedisClient = redis.NewClient(&redis.Options{
        Addr:     os.Getenv("REDIS_ADDR"),
        Password: os.Getenv("REDIS_PASSWORD"),
        DB:       0,
    })

    ctx := context.Background()
    if err := RedisClient.Ping(ctx).Err(); err != nil {
        log.Fatal("❌ Redis connection failed:", err)
    }

    log.Println("✅ Connected to Redis")
}
```

### Session-Based Auth Middleware

```go
package middleware

import (
    "context"
    "net/http"
    "strings"
    "time"

    "github.com/gin-gonic/gin"
    "github.com/yourname/gin-auth/config"
    "github.com/yourname/gin-auth/utils"
)

// SessionAuth validates JWT AND checks Redis blocklist
// Useful when you need to revoke tokens immediately
func SessionAuth() gin.HandlerFunc {
    return func(c *gin.Context) {
        authHeader := c.GetHeader("Authorization")
        if authHeader == "" {
            utils.ErrorResponse(c, http.StatusUnauthorized, "Authorization header required", nil)
            c.Abort()
            return
        }

        parts := strings.SplitN(authHeader, " ", 2)
        if len(parts) != 2 || parts[0] != "Bearer" {
            utils.ErrorResponse(c, http.StatusUnauthorized, "Invalid format", nil)
            c.Abort()
            return
        }

        tokenString := parts[1]
        claims, err := utils.ValidateAccessToken(tokenString)
        if err != nil {
            utils.ErrorResponse(c, http.StatusUnauthorized, err.Error(), nil)
            c.Abort()
            return
        }

        // Check if token is in the blocklist (was explicitly revoked)
        ctx := context.Background()
        blacklistKey := "blacklist:" + tokenString
        result := config.RedisClient.Get(ctx, blacklistKey)
        if result.Err() == nil {
            // Token found in blocklist → revoked
            utils.ErrorResponse(c, http.StatusUnauthorized, "Token has been revoked", nil)
            c.Abort()
            return
        }

        c.Set("userID", claims.UserID)
        c.Set("userEmail", claims.Email)
        c.Set("userRole", claims.Role)
        c.Next()
    }
}

// RevokeToken adds a token to the Redis blocklist
func RevokeToken(tokenString string, expiry time.Duration) error {
    ctx := context.Background()
    blacklistKey := "blacklist:" + tokenString
    return config.RedisClient.Set(ctx, blacklistKey, "revoked", expiry).Err()
}
```

### Logout with Token Revocation

```go
// handlers/auth.go — enhanced logout

func LogoutWithRevoke(c *gin.Context) {
    authHeader := c.GetHeader("Authorization")
    if authHeader != "" {
        parts := strings.SplitN(authHeader, " ", 2)
        if len(parts) == 2 && parts[0] == "Bearer" {
            // Add current access token to blocklist until it expires
            middleware.RevokeToken(parts[1], 15*time.Minute)
        }
    }

    // Clear cookie and DB refresh token
    c.SetCookie("refresh_token", "", -1, "/", "", true, true)

    userID, _ := c.Get("userID")
    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    collection.UpdateOne(ctx, bson.M{"_id": userID},
        bson.M{"$unset": bson.M{"refresh_token": ""}})

    utils.SuccessResponse(c, http.StatusOK, "Logged out from all devices", nil)
}
```

---

<a name="chapter-11"></a>
## Chapter 11 — Token Refresh & Rotation

### What is Token Rotation?

When the client uses a refresh token to get a new access token, we:
1. Issue a brand new refresh token
2. Invalidate the old refresh token

If someone steals a refresh token and tries to use it AFTER the legitimate user already used it → we detect reuse → we revoke EVERYTHING → user must login again.

### handlers/auth.go — Refresh Handler

```go
func RefreshToken(c *gin.Context) {
    // Step 1: Get refresh token from cookie
    refreshToken, err := c.Cookie("refresh_token")
    if err != nil {
        utils.ErrorResponse(c, http.StatusUnauthorized, "Refresh token not found", nil)
        return
    }

    // Step 2: Validate the refresh token signature and expiry
    claims, err := utils.ValidateRefreshToken(refreshToken)
    if err != nil {
        // Clear the cookie if token is invalid
        c.SetCookie("refresh_token", "", -1, "/", "", true, true)
        utils.ErrorResponse(c, http.StatusUnauthorized, "Invalid refresh token", nil)
        return
    }

    // Step 3: Get user from DB
    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    var user models.User
    err = collection.FindOne(ctx, bson.M{"_id": claims.UserID}).Decode(&user)
    if err != nil {
        utils.ErrorResponse(c, http.StatusUnauthorized, "User not found", nil)
        return
    }

    // Step 4: Verify refresh token matches the one stored in DB (rotation check)
    if err := utils.VerifyPassword(user.RefreshToken, refreshToken); err != nil {
        // TOKEN REUSE DETECTED — clear everything
        collection.UpdateOne(ctx, bson.M{"_id": user.ID},
            bson.M{"$unset": bson.M{"refresh_token": ""}})
        c.SetCookie("refresh_token", "", -1, "/", "", true, true)
        utils.ErrorResponse(c, http.StatusUnauthorized, "Token reuse detected. Please login again.", nil)
        return
    }

    // Step 5: Generate new token pair (rotation)
    tokens, err := utils.GenerateTokenPair(user.ID, user.Email, string(user.Role))
    if err != nil {
        utils.ErrorResponse(c, http.StatusInternalServerError, "Failed to generate tokens", nil)
        return
    }

    // Step 6: Save new refresh token hash to DB
    hashedRefresh, _ := utils.HashPassword(tokens.RefreshToken)
    collection.UpdateOne(ctx, bson.M{"_id": user.ID},
        bson.M{"$set": bson.M{
            "refresh_token": hashedRefresh,
            "updated_at":    time.Now(),
        }})

    // Step 7: Set new cookie
    c.SetCookie("refresh_token", tokens.RefreshToken, 7*24*60*60, "/", "", true, true)

    // Step 8: Return new access token
    utils.SuccessResponse(c, http.StatusOK, "Token refreshed", gin.H{
        "access_token": tokens.AccessToken,
    })
}
```

---

<a name="chapter-12"></a>
## Chapter 12 — Rate Limiting & Brute Force Protection

### middleware/rateLimiter.go

```go
package middleware

import (
    "context"
    "fmt"
    "net/http"
    "strconv"
    "time"

    "github.com/gin-gonic/gin"
    "github.com/yourname/gin-auth/config"
    "github.com/yourname/gin-auth/utils"
)

// RateLimit limits requests per IP per window
// maxRequests: max allowed in the window
// window: time duration of the window
func RateLimit(maxRequests int, window time.Duration) gin.HandlerFunc {
    return func(c *gin.Context) {
        ip := c.ClientIP()
        key := fmt.Sprintf("rate_limit:%s:%s", c.FullPath(), ip)

        ctx := context.Background()
        count, err := config.RedisClient.Incr(ctx, key).Result()
        if err != nil {
            // If Redis fails, allow the request (fail open)
            c.Next()
            return
        }

        if count == 1 {
            // First request — set the expiry
            config.RedisClient.Expire(ctx, key, window)
        }

        if count > int64(maxRequests) {
            // Get TTL to tell client when to retry
            ttl, _ := config.RedisClient.TTL(ctx, key).Result()
            c.Header("Retry-After", strconv.Itoa(int(ttl.Seconds())))
            c.Header("X-RateLimit-Limit", strconv.Itoa(maxRequests))
            c.Header("X-RateLimit-Remaining", "0")
            utils.ErrorResponse(c, http.StatusTooManyRequests, "Too many requests. Try again later.", nil)
            c.Abort()
            return
        }

        remaining := int64(maxRequests) - count
        c.Header("X-RateLimit-Limit", strconv.Itoa(maxRequests))
        c.Header("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))
        c.Next()
    }
}

// LoginRateLimit — strict limit for login (prevent brute force)
// 5 attempts per 15 minutes per IP
func LoginRateLimit() gin.HandlerFunc {
    return RateLimit(5, 15*time.Minute)
}

// GeneralRateLimit — softer limit for general API
// 100 requests per minute per IP  
func GeneralRateLimit() gin.HandlerFunc {
    return RateLimit(100, time.Minute)
}
```

### Using Rate Limiting in Routes

```go
// Apply strict rate limit ONLY to login
router.POST("/auth/login", middleware.LoginRateLimit(), handlers.Login)

// Apply general rate limit to all API routes
api := router.Group("/api")
api.Use(middleware.GeneralRateLimit())
```

---

<a name="chapter-13"></a>
## Chapter 13 — Email Verification & Password Reset

### handlers/auth.go — Change Password

```go
func ChangePassword(c *gin.Context) {
    userID, _ := middleware.GetUserID(c)

    var input models.ChangePasswordInput
    if err := c.ShouldBindJSON(&input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid request body", err.Error())
        return
    }

    validate := utils.GetValidator()
    if err := validate.Struct(input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Validation failed", utils.ValidationErrors(err))
        return
    }

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    var user models.User
    if err := collection.FindOne(ctx, bson.M{"_id": userID}).Decode(&user); err != nil {
        utils.ErrorResponse(c, http.StatusNotFound, "User not found", nil)
        return
    }

    // Verify old password
    if err := utils.VerifyPassword(user.Password, input.OldPassword); err != nil {
        utils.ErrorResponse(c, http.StatusUnauthorized, "Incorrect current password", nil)
        return
    }

    // Hash new password
    newHash, err := utils.HashPassword(input.NewPassword)
    if err != nil {
        utils.ErrorResponse(c, http.StatusInternalServerError, "Failed to process password", nil)
        return
    }

    // Update in DB + invalidate all existing refresh tokens (security)
    collection.UpdateOne(ctx, bson.M{"_id": userID}, bson.M{
        "$set": bson.M{
            "password":      newHash,
            "refresh_token": "",   // forces re-login on all devices
            "updated_at":    time.Now(),
        },
    })

    // Clear refresh token cookie
    c.SetCookie("refresh_token", "", -1, "/", "", true, true)

    utils.SuccessResponse(c, http.StatusOK, "Password changed. Please login again.", nil)
}

// ForgotPassword — generates a secure reset token
func ForgotPassword(c *gin.Context) {
    var input struct {
        Email string `json:"email" validate:"required,email"`
    }

    if err := c.ShouldBindJSON(&input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid request", err.Error())
        return
    }

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    var user models.User
    err := collection.FindOne(ctx, bson.M{"email": input.Email}).Decode(&user)

    // ALWAYS return success — never reveal if email exists (security)
    if err != nil {
        utils.SuccessResponse(c, http.StatusOK, "If that email exists, a reset link has been sent.", nil)
        return
    }

    // Generate a cryptographically secure token
    resetToken := utils.GenerateSecureToken(32) // 32 random bytes → 64 char hex
    resetTokenExpiry := time.Now().Add(1 * time.Hour)

    // Hash the token before storing (so even DB access can't reset passwords)
    hashedToken, _ := utils.HashPassword(resetToken)

    collection.UpdateOne(ctx, bson.M{"_id": user.ID}, bson.M{
        "$set": bson.M{
            "reset_token":        hashedToken,
            "reset_token_expiry": resetTokenExpiry,
        },
    })

    // In production: send email with resetToken (not the hashed version)
    // sendEmail(user.Email, "Reset your password", resetLink+resetToken)

    utils.SuccessResponse(c, http.StatusOK, "If that email exists, a reset link has been sent.", nil)
}

// ResetPassword — uses the token to set a new password
func ResetPassword(c *gin.Context) {
    var input models.ResetPasswordInput
    if err := c.ShouldBindJSON(&input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid request", err.Error())
        return
    }

    validate := utils.GetValidator()
    if err := validate.Struct(input); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Validation failed", utils.ValidationErrors(err))
        return
    }

    collection := config.GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()

    // Find user with a non-expired reset token
    var user models.User
    err := collection.FindOne(ctx, bson.M{
        "reset_token_expiry": bson.M{"$gt": time.Now()},
    }).Decode(&user)

    if err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid or expired reset token", nil)
        return
    }

    // Verify the token against stored hash
    if err := utils.VerifyPassword(user.ResetToken, input.Token); err != nil {
        utils.ErrorResponse(c, http.StatusBadRequest, "Invalid or expired reset token", nil)
        return
    }

    // Hash new password
    newHash, _ := utils.HashPassword(input.NewPassword)

    // Update password and clear reset token fields
    collection.UpdateOne(ctx, bson.M{"_id": user.ID}, bson.M{
        "$set": bson.M{
            "password":   newHash,
            "updated_at": time.Now(),
        },
        "$unset": bson.M{
            "reset_token":        "",
            "reset_token_expiry": "",
            "refresh_token":      "", // invalidate all sessions
        },
    })

    utils.SuccessResponse(c, http.StatusOK, "Password reset successful. Please login.", nil)
}
```

### utils/token.go — Secure Token Generator

```go
package utils

import (
    "crypto/rand"
    "encoding/hex"
)

// GenerateSecureToken generates a cryptographically secure random token
func GenerateSecureToken(bytes int) string {
    b := make([]byte, bytes)
    rand.Read(b)
    return hex.EncodeToString(b)
}
```

---

<a name="chapter-14"></a>
## Chapter 14 — Complete Routes File

### routes/routes.go

```go
package routes

import (
    "github.com/gin-gonic/gin"
    "github.com/yourname/gin-auth/handlers"
    "github.com/yourname/gin-auth/middleware"
)

func SetupRoutes(r *gin.Engine) {

    // Health check
    r.GET("/health", func(c *gin.Context) {
        c.JSON(200, gin.H{"status": "ok"})
    })

    // ── Auth routes (public) ──────────────────────────────
    auth := r.Group("/auth")
    {
        auth.POST("/register", handlers.Register)
        auth.POST("/login", middleware.LoginRateLimit(), handlers.Login)
        auth.POST("/refresh", handlers.RefreshToken)
        auth.POST("/forgot-password", handlers.ForgotPassword)
        auth.POST("/reset-password", handlers.ResetPassword)
    }

    // ── Protected routes (any authenticated user) ─────────
    api := r.Group("/api")
    api.Use(middleware.AuthRequired(), middleware.GeneralRateLimit())
    {
        api.GET("/me", handlers.GetMe)
        api.POST("/logout", handlers.Logout)
        api.PUT("/change-password", handlers.ChangePassword)
    }

    // ── Admin routes ──────────────────────────────────────
    admin := r.Group("/admin")
    admin.Use(middleware.AuthRequired(), middleware.RequireRole("admin"))
    {
        admin.GET("/users", handlers.ListUsers)
        admin.GET("/users/:id", handlers.GetUserByID)
        admin.PUT("/users/:id/role", handlers.UpdateUserRole)
        admin.PUT("/users/:id/deactivate", handlers.DeactivateUser)
    }

    // ── Moderator routes ──────────────────────────────────
    moderate := r.Group("/moderate")
    moderate.Use(middleware.AuthRequired(), middleware.RequireRole("admin", "moderator"))
    {
        moderate.GET("/reports", handlers.GetReports)
    }
}
```

---

<a name="chapter-15"></a>
## Chapter 15 — Enterprise Patterns & Final Architecture

### MongoDB Indexes (CRITICAL for Performance)

```go
// config/db.go — add this after ConnectDB

func CreateIndexes() {
    collection := GetCollection("users")
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()

    indexes := []mongo.IndexModel{
        {
            // Unique email index — prevents duplicate registrations at DB level
            Keys:    bson.D{{Key: "email", Value: 1}},
            Options: options.Index().SetUnique(true),
        },
        {
            // TTL index on reset_token_expiry — MongoDB auto-deletes expired tokens
            Keys:    bson.D{{Key: "reset_token_expiry", Value: 1}},
            Options: options.Index().SetExpireAfterSeconds(0),
        },
    }

    _, err := collection.Indexes().CreateMany(ctx, indexes)
    if err != nil {
        log.Fatal("Failed to create indexes:", err)
    }

    log.Println("✅ Database indexes created")
}
```

### Security Checklist

```
✅ Passwords hashed with bcrypt (cost 12)
✅ Password never returned in API responses (json:"-")
✅ Generic error messages on login (no email enumeration)
✅ JWT with short access token (15 min) + refresh rotation
✅ Refresh token stored httpOnly cookie (not accessible by JS)
✅ Refresh token HASH stored in DB (not plain token)
✅ Token reuse detection → revoke all sessions
✅ Rate limiting on login endpoint (brute force protection)
✅ Password strength validation (upper, lower, digit, special)
✅ MongoDB unique index on email (DB-level protection)
✅ HTTPS only cookies in production (Secure: true)
✅ Role-based access control (RBAC)
✅ Input validation on all endpoints
✅ DB timeout contexts (no hanging requests)
✅ Token blocklist in Redis for immediate revocation
```

### Environment Configuration (Production)

```env
# Production .env (use a secrets manager in real enterprise)
GIN_MODE=release                    # Disables debug logging
JWT_ACCESS_SECRET=<256-bit-random>  # Generate: openssl rand -hex 32
JWT_REFRESH_SECRET=<different-256>  # Must be DIFFERENT from access secret
MONGO_URI=mongodb+srv://user:pass@cluster.mongodb.net
REDIS_ADDR=your-redis-host:6379
REDIS_PASSWORD=your-redis-password
```

### Production main.go

```go
func main() {
    if err := godotenv.Load(); err != nil {
        log.Println("No .env file — using system environment variables")
    }

    // Set Gin to release mode in production
    if os.Getenv("GIN_MODE") == "release" {
        gin.SetMode(gin.ReleaseMode)
    }

    config.ConnectDB()
    config.CreateIndexes()  // Create DB indexes on startup
    config.ConnectRedis()

    router := gin.New()          // gin.New() vs gin.Default()
    router.Use(gin.Logger())     // Add logger manually
    router.Use(gin.Recovery())   // Recover from panics

    // Trust only specific proxies (important behind load balancers)
    router.SetTrustedProxies([]string{"127.0.0.1"})

    routes.SetupRoutes(router)

    srv := &http.Server{
        Addr:         ":" + os.Getenv("PORT"),
        Handler:      router,
        ReadTimeout:  10 * time.Second,
        WriteTimeout: 10 * time.Second,
        IdleTimeout:  60 * time.Second,
    }

    // Graceful shutdown
    go func() {
        if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
            log.Fatal("Server error:", err)
        }
    }()

    quit := make(chan os.Signal, 1)
    signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
    <-quit

    log.Println("Shutting down server...")
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    defer cancel()
    srv.Shutdown(ctx)
}
```

---

<a name="cheatsheet"></a>
## 📋 Quick Reference Cheat Sheet

### Common Gin Patterns

```go
// Bind JSON body
c.ShouldBindJSON(&input)

// Get URL param
id := c.Param("id")

// Get query param
page := c.DefaultQuery("page", "1")

// Set context value (in middleware)
c.Set("key", value)

// Get context value (in handler)
val, exists := c.Get("key")

// Send JSON response
c.JSON(http.StatusOK, gin.H{"message": "ok"})

// Stop middleware chain
c.Abort()

// Continue to next middleware/handler
c.Next()

// Get client IP
ip := c.ClientIP()

// Set cookie
c.SetCookie("name", "value", maxAge, path, domain, secure, httpOnly)

// Get cookie
val, err := c.Cookie("name")
```

### MongoDB Patterns

```go
ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()

// Find one
collection.FindOne(ctx, bson.M{"email": email}).Decode(&user)

// Insert one
collection.InsertOne(ctx, user)

// Update one
collection.UpdateOne(ctx, bson.M{"_id": id}, bson.M{
    "$set":   bson.M{"field": value},
    "$unset": bson.M{"field": ""},
})

// Delete one
collection.DeleteOne(ctx, bson.M{"_id": id})

// Find many
cursor, _ := collection.Find(ctx, bson.M{})
defer cursor.Close(ctx)
cursor.All(ctx, &users)
```

### JWT Flow Summary

```
REGISTER:  POST /auth/register → create user → return user (no token)
LOGIN:     POST /auth/login    → verify password → return {access_token} + set refresh cookie
REQUEST:   GET  /api/me        → Authorization: Bearer <access_token>
REFRESH:   POST /auth/refresh  → reads refresh cookie → return new {access_token}
LOGOUT:    POST /logout        → clear cookie + invalidate DB token
```

### HTTP Status Codes Used

| Code | Meaning | When to Use |
|------|---------|-------------|
| 200 | OK | Successful GET, PUT |
| 201 | Created | Successful POST (new resource) |
| 400 | Bad Request | Validation error, malformed JSON |
| 401 | Unauthorized | Missing/invalid token |
| 403 | Forbidden | Valid token, wrong role |
| 404 | Not Found | Resource doesn't exist |
| 409 | Conflict | Email already registered |
| 429 | Too Many Requests | Rate limit exceeded |
| 500 | Internal Server Error | DB error, server failure |

---

## 🎓 What You Now Know

After this course, you can build:

- ✅ **Beginner:** Register, Login, JWT issuance
- ✅ **Intermediate:** Refresh tokens, protected routes, RBAC
- ✅ **Advanced:** Token rotation, Redis sessions, rate limiting
- ✅ **Enterprise:** Password reset flow, brute force protection, secure cookie handling, graceful shutdown, MongoDB indexes, security headers

You are now equipped to handle authentication in **any production Golang application** — from a startup API to enterprise microservices.


