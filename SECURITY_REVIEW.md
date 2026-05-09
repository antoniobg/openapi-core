# Security Review — openapi-core

**Date:** 2026-05-09  
**Version:** 0.15.0a1  
**Reviewer:** Automated At-Rest Security Scanner  

## Summary

| # | Severity | Title | Location |
|---|----------|-------|----------|
| 1 | HIGH | OAuth2/OpenID Connect Authentication Bypass | `openapi_core/security/providers.py:11-13` |
| 2 | MEDIUM | Information Disclosure in Error Handlers | `openapi_core/contrib/{django,flask,falcon}/handlers.py` |

---

## Finding 1: OAuth2/OpenID Connect Authentication Bypass

**Severity:** HIGH  
**Location:** `openapi_core/security/providers.py:11-13`, `openapi_core/security/factories.py:11-12`  
**Verified:** Yes

### Description

When an OpenAPI specification defines security schemes of type `oauth2` or `openIdConnect`, the library's `UnsupportedProvider` handles the security check. This provider only emits a Python `warnings.warn()` and implicitly returns `None` — it does **not** raise a `SecurityError`. As a result, the security validation logic in `RequestValidator._get_security()` considers the requirement satisfied and allows the request through without any authentication verification.

### Impact

Any application using openapi-core's middleware (Django `DjangoOpenAPIMiddleware`, Flask `FlaskOpenAPIViewDecorator`, or Falcon `FalconOpenAPIMiddleware`) with an OpenAPI spec that relies on `oauth2` or `openIdConnect` security schemes will **silently accept all requests as authenticated**, regardless of whether valid credentials are provided. This is a complete authentication bypass for the most common modern API security scheme.

### Attack Path

1. Target application deploys openapi-core middleware with an OpenAPI spec defining OAuth2 security.
2. Attacker sends a request to any OAuth2-protected endpoint **without any credentials**.
3. `SecurityProviderFactory.create()` resolves the `oauth2` type to `UnsupportedProvider`.
4. `UnsupportedProvider.__call__()` emits a warning and returns `None`.
5. `_get_security_value()` returns `None` — no `SecurityError` is raised.
6. `_get_security()` returns `{scheme_name: None}`, treating security as satisfied.
7. The middleware passes the request through to the application handler.
8. Attacker gains unauthenticated access to protected resources.

### Evidence

```python
# openapi_core/security/providers.py:11-13
class UnsupportedProvider(BaseProvider):
    def __call__(self, request):
        warnings.warn("Unsupported scheme type")
        # implicitly returns None — no SecurityError raised
```

```python
# openapi_core/security/factories.py:8-12
PROVIDERS = {
    "apiKey": ApiKeyProvider,
    "http": HttpProvider,
    "oauth2": UnsupportedProvider,      # ← silently passes
    "openIdConnect": UnsupportedProvider, # ← silently passes
}
```

```python
# openapi_core/validation/request/validators.py:112-121
for security_requirement in security:
    try:
        return {
            scheme_name: self._get_security_value(scheme_name, request)
            for scheme_name in list(security_requirement.keys())
        }
    except SecurityError:  # Never raised by UnsupportedProvider
        continue
raise InvalidSecurity  # Never reached for oauth2/openIdConnect
```

### Remediation

`UnsupportedProvider.__call__()` should raise `SecurityError` to signal that the security requirement cannot be satisfied, rather than silently returning `None`:

```python
class UnsupportedProvider(BaseProvider):
    def __call__(self, request):
        raise SecurityError(
            f"Security scheme type '{self.scheme['type']}' is not supported. "
            "Cannot validate security requirement."
        )
```

Alternatively, provide actual OAuth2/OIDC token validation, or clearly document that these schemes are not enforced and must be handled separately by the application.

---

## Finding 2: Information Disclosure in Error Handlers

**Severity:** MEDIUM  
**Location:** `openapi_core/contrib/django/handlers.py:33-38`, `openapi_core/contrib/flask/handlers.py:33-38`, `openapi_core/contrib/falcon/handlers.py:44-49`  
**Verified:** Yes

### Description

All three framework error handlers (Django, Flask, Falcon) return detailed internal information in JSON error responses:

1. `"title": str(error)` — includes user-submitted values, schema validation details, internal server URLs, and exception messages.
2. `"class": str(type(error))` — reveals full internal Python module paths (e.g., `<class 'openapi_core.unmarshalling.schemas.exceptions.InvalidSchemaValue'>`).

### Impact

An attacker can trigger validation errors by sending malformed requests and receive responses that expose:
- Internal Python package structure and module paths
- Expected schema types and validation rules (useful for crafting valid attack payloads)
- Server URL patterns from the OpenAPI spec
- Full error details with stack-like information

This information aids attackers in reconnaissance and crafting targeted attacks against the application.

### Attack Path

1. Attacker sends a request with an invalid body/parameter to a protected endpoint.
2. Validation fails, creating an `InvalidSchemaValue` error containing the submitted value and schema errors.
3. The error handler calls `str(error)` which formats the full error including `"Value {value} not valid for schema of type {type}: {errors}"`.
4. The handler also calls `str(type(error))` producing `"<class 'openapi_core.unmarshalling.schemas.exceptions.InvalidSchemaValue'>"`.
5. Both are returned in the JSON response, exposing internal structure.

### Evidence

```python
# openapi_core/contrib/django/handlers.py:33-38
@classmethod
def format_openapi_error(cls, error):
    return {
        "title": str(error),  # Leaks values, schema details, URLs
        "status": cls.OPENAPI_ERROR_STATUS.get(error.__class__, 400),
        "class": str(type(error)),  # Leaks internal module paths
    }
```

```python
# openapi_core/unmarshalling/schemas/exceptions.py:26-29
def __str__(self):
    return (
        "Value {value} not valid for schema of type {type}: {errors}"
    ).format(value=self.value, type=self.type, errors=self.schema_errors)
```

### Remediation

Remove the `"class"` field entirely and sanitize error titles to avoid reflecting raw user input or internal details:

```python
@classmethod
def format_openapi_error(cls, error):
    return {
        "title": cls.OPENAPI_ERROR_TITLES.get(
            error.__class__, "Request validation failed"
        ),
        "status": cls.OPENAPI_ERROR_STATUS.get(error.__class__, 400),
    }
```
