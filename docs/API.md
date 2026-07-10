# Community API Reference

Base URL: `https://2026itprgm.parin.asia`

All requests/responses use `Content-Type: application/json`. Passwords and post
bodies are sent as plain text over HTTPS; the Worker performs all hashing and
encryption server-side.

---

## POST /api/posts

Create a new anonymous post. The Worker encrypts `body` with AES-256-GCM
(key derived from `password` via PBKDF2) and hashes `password` with SHA-3-512
before writing to D1.

**Headers**

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |

**Request Body**

```json
{
  "body": "This is my anonymous post.",
  "password": "correct-horse-battery"
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `body` | string | yes | 1–10000 characters |
| `password` | string | yes | minimum 4 characters |

**Response `201 Created`**

```json
{
  "id": "b3f1c2a4-1234-4a1b-9c3d-abcdef123456",
  "created_at": 1783843200000
}
```

**Error Responses**

`400 Bad Request`

```json
{
  "error": {
    "code": "INVALID_BODY",
    "message": "body must be a non-empty string up to 10000 characters."
  }
}
```

```json
{
  "error": {
    "code": "INVALID_PASSWORD",
    "message": "password must be a string of at least 4 characters."
  }
}
```

```json
{
  "error": {
    "code": "INVALID_JSON",
    "message": "Request body must be valid JSON."
  }
}
```

---

## POST /api/posts/:id/verify

Fetch a post and decrypt its body using the supplied password. The Worker
verifies the SHA-3-512 password hash before decrypting with AES-256-GCM.

**Headers**

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |

**Path Parameters**

| Param | Type | Description |
|---|---|---|
| `id` | string (UUID) | Post identifier |

**Request Body**

```json
{
  "password": "correct-horse-battery"
}
```

| Field | Type | Required |
|---|---|---|
| `password` | string | yes |

**Response `200 OK`**

```json
{
  "id": "b3f1c2a4-1234-4a1b-9c3d-abcdef123456",
  "body": "This is my anonymous post.",
  "created_at": 1783843200000
}
```

**Error Responses**

`404 Not Found`

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "Post not found."
  }
}
```

`401 Unauthorized`

```json
{
  "error": {
    "code": "INVALID_PASSWORD",
    "message": "Incorrect password."
  }
}
```

```json
{
  "error": {
    "code": "DECRYPTION_FAILED",
    "message": "Failed to decrypt post body."
  }
}
```

`400 Bad Request`

```json
{
  "error": {
    "code": "INVALID_PASSWORD",
    "message": "password is required."
  }
}
```

---

## DELETE /api/posts/:id

Verify the password hash, then permanently delete the post from D1.

**Headers**

| Header | Value |
|---|---|
| `Content-Type` | `application/json` |

**Path Parameters**

| Param | Type | Description |
|---|---|---|
| `id` | string (UUID) | Post identifier |

**Request Body**

```json
{
  "password": "correct-horse-battery"
}
```

| Field | Type | Required |
|---|---|---|
| `password` | string | yes |

**Response `200 OK`**

```json
{
  "success": true,
  "id": "b3f1c2a4-1234-4a1b-9c3d-abcdef123456"
}
```

**Error Responses**

`404 Not Found`

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "Post not found."
  }
}
```

`401 Unauthorized`

```json
{
  "error": {
    "code": "INVALID_PASSWORD",
    "message": "Incorrect password."
  }
}
```

`400 Bad Request`

```json
{
  "error": {
    "code": "INVALID_PASSWORD",
    "message": "password is required."
  }
}
```

---

## Common Errors

`404 Not Found` (unmatched route)

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "Route not found."
  }
}
```

`500 Internal Server Error`

```json
{
  "error": {
    "code": "INTERNAL_ERROR",
    "message": "An unexpected error occurred."
  }
}
```
