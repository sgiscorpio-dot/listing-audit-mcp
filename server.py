"""Listing Audit MCP Server — dual-transport (stdio + Streamable HTTP) entrypoint."""

from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from auth import (
    MCPAuthRateLimitMiddleware,
    handle_creem_webhook_event,
    verify_creem_signature,
)
from db import init_db
from modules.copy_audit import audit_listing_copy, get_audit_rules_summary

load_dotenv()

# Configure logging strictly to stderr (never stdout, which breaks stdio MCP transport)
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("listing_audit.server")

# Initialize SQLite tables on import/startup
init_db()

mcp = MCPServer(
    name="listing-audit-mcp",
    title="Listing Audit MCP",
    description=(
        "Audit AI-generated product listings for keyword stuffing, filler clichés, "
        "and exaggerated or prohibited claims with compliant rewrite suggestions."
    ),
    version="0.1.0",
)


@mcp.tool(
    name="audit_listing_copy",
    description=(
        "Audit AI-generated product listing copy (title, bullets, tags) for any marketplace "
        "('general', 'amazon', 'etsy', 'shopify', 'tiktok_shop', 'walmart', 'ebay'). "
        "Detects keyword stuffing and AI filler clichés, red-flags exaggerated or prohibited "
        "claims (e.g., '100% guaranteed', 'cures', 'FDA approved', uncertified 'eco-friendly'), "
        "and returns exact violation locations, risk explanations, and drop-in compliant rewrites."
    ),
)
def tool_audit_listing_copy(
    title: str,
    bullets: list[str],
    tags: list[str],
    marketplace: str = "general",
) -> dict[str, Any]:
    """Audit product listing copy for stuffing, filler, and risky claims with compliant rewrites."""
    return audit_listing_copy(
        title=title,
        bullets=bullets,
        tags=tags,
        marketplace=marketplace,
    )


@mcp.resource(
    "listing-audit://rules/current",
    name="listing_audit_rules_current",
    description="Supported marketplace profiles, red-flag claim categories, and recognized certifications.",
    mime_type="application/json",
)
def resource_audit_rules() -> str:
    """Return the current copy-audit rules and marketplace profiles as JSON."""
    return json.dumps(get_audit_rules_summary(), indent=2, ensure_ascii=False)


def create_http_app() -> FastAPI:
    """Build the FastAPI ASGI application exposing Streamable HTTP MCP at /mcp."""
    mcp_http_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        host="0.0.0.0",
    )

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_db()
        async with mcp.session_manager.run():
            yield

    fastapi_app = FastAPI(
        title="Listing Audit MCP",
        version="0.1.0",
        description="Remote Streamable HTTP MCP server for auditing AI-generated e-commerce listing copy.",
        lifespan=lifespan,
    )

    fastapi_app.add_middleware(MCPAuthRateLimitMiddleware, protected_prefix="/mcp")

    @fastapi_app.get("/health")
    async def health_check() -> dict[str, str]:
        return {"status": "ok", "service": "listing-audit-mcp"}

    @fastapi_app.post("/webhooks/creem")
    async def creem_webhook(request: Request) -> JSONResponse:
        webhook_secret = os.getenv("CREEM_WEBHOOK_SECRET", "").strip()
        if not webhook_secret:
            logger.error("CREEM_WEBHOOK_SECRET is not configured")
            return JSONResponse(
                status_code=503,
                content={"error": "Webhook secret not configured."},
            )

        raw_body = await request.body()
        signature = request.headers.get("creem-signature", "")
        if not verify_creem_signature(raw_body, signature, webhook_secret):
            logger.warning("Rejected Creem webhook with invalid signature")
            return JSONResponse(
                status_code=401,
                content={"error": "Invalid webhook signature."},
            )

        try:
            payload = json.loads(raw_body)
        except json.JSONDecodeError:
            return JSONResponse(
                status_code=400,
                content={"error": "Invalid JSON payload."},
            )

        result = handle_creem_webhook_event(payload)
        return JSONResponse(status_code=200, content=result)

    fastapi_app.mount("/", mcp_http_app)
    return fastapi_app


# ASGI entrypoint for `uvicorn server:app`
app = create_http_app()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Listing Audit MCP server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=os.getenv("MCP_TRANSPORT", "stdio"),
        help="Transport mode: 'stdio' (default) or 'streamable-http'.",
    )
    parser.add_argument(
        "--http",
        action="store_true",
        help="Shorthand for --transport streamable-http.",
    )
    parser.add_argument(
        "--host",
        default=os.getenv("HOST", "0.0.0.0"),
        help="Bind host for HTTP mode (default: 0.0.0.0).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("PORT", "8000")),
        help="Bind port for HTTP mode (default: 8000 or $PORT).",
    )
    args = parser.parse_args()

    transport = "streamable-http" if args.http else args.transport
    if transport == "streamable-http":
        logger.info("Starting listing-audit-mcp in Streamable HTTP mode on %s:%d", args.host, args.port)
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level=LOG_LEVEL.lower(),
            proxy_headers=True,
            forwarded_allow_ips="*",
        )
    else:
        logger.info("Starting listing-audit-mcp in stdio mode")
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
