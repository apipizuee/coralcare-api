# CoralCare API

Server for the CoralCare Android application (coral health monitoring and early bleaching detection).
Health check: `/api/health`.

Runs as a Docker web service on Render. Settings (database, e-mail, secret key) are entered as
environment variables in the Render dashboard, never in this repository.
