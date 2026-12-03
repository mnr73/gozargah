#!/bin/sh
# Regenerate the TypeScript types of the API from api/openapi.yaml (the single source of truth).
# The UI (phase 4) imports api/schema.d.ts. Needs node; downloads openapi-typescript on first use.
cd "$(dirname "$0")/.." || exit 1
exec npx --yes openapi-typescript@7 api/openapi.yaml -o api/schema.d.ts
