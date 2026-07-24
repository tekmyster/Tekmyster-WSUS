# 0001: Separate Administrative And WSUS Listeners

Status: accepted, 2026-07-16.

The WUA-facing protocol requires low-level control over SOAP, status codes, TLS, raw capture, and content ranges. The administrative surface benefits from FastAPI validation and OpenAPI. They therefore use separate sockets, route registries, middleware, authentication, body limits, and rate limits in one process.

The static web console remains on the WSUS TLS listener for same-origin operation. Its read-only API aliases require the admin bearer token and are documented as an exception, not as equivalent isolation.
