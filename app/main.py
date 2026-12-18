from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from . import ai, auth, rbac
from .auth import AuthContext, current_user
from .tools import ToolDenied, ToolInvalid, run_tool

app = FastAPI(title="Shivizer ERP AI Copilot (prototype)", docs_url="/api/docs", openapi_url="/api/openapi.json")

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")      # a body containing tenant_id / role / sql => 422, never silently honoured

class LoginIn(Strict):
    tenant: str = Field(min_length=1, max_length=32)
    email: str = Field(min_length=3, max_length=160)
    password: str = Field(min_length=1, max_length=200)

class AskIn(Strict):
    question: str = Field(min_length=1, max_length=500)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                         "Cache-Control": "no-store",
                         "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"})
    return resp

@app.exception_handler(Exception)
async def unhandled(_, __):
    return JSONResponse({"detail": "Internal error"}, status_code=500)     # no stack traces / SQL text to clients

def _call(ctx: AuthContext, tool: str, args: dict):
    try:
        return run_tool(ctx, tool, args)
    except ToolDenied as e:
        raise HTTPException(403, "Forbidden")
    except ToolInvalid as e:
        raise HTTPException(422, str(e))

@app.post("/api/auth/login")
def login(body: LoginIn):
    return auth.login(body.tenant, body.email, body.password)

@app.get("/api/me")
def me(ctx: AuthContext = Depends(current_user)):
    return {"email": ctx.email, "role": ctx.role, "tenant_code": ctx.tenant_code, "permissions": sorted(rbac.ROLE_PERMISSIONS[ctx.role])}

@app.post("/api/ai/ask")
def ask(body: AskIn, ctx: AuthContext = Depends(current_user)):
    try:
        return ai.ask(ctx, body.question)
    except ToolInvalid as e:
        raise HTTPException(422, str(e))

@app.get("/api/inventory")
def inventory(low_stock_only: bool = False, ctx: AuthContext = Depends(current_user)):
    return _call(ctx, "inventory_status", {"low_stock_only": low_stock_only})

@app.get("/api/sales/orders/{order_id}")
def sales_order(order_id: int, ctx: AuthContext = Depends(current_user)):
    res = _call(ctx, "get_sales_order", {"order_id": order_id})
    if not res["rows"]:
        raise HTTPException(404, "Not found")          # same answer for 'missing' and 'belongs to another tenant'
    return res["rows"][0]

@app.get("/api/dashboard")
def dashboard(ctx: AuthContext = Depends(current_user)):
    """Role-aware widgets, all produced by the same guarded tool layer the AI uses."""
    plan = [("sales", "Sales by product (30d)", "sales_summary", {"days": 30, "group_by": "product", "limit": 6}),
            ("sales", "Recent sales orders", "list_sales_orders", {"limit": 5}),
            ("purchases", "Purchase spend by vendor (30d)", "purchase_summary", {"days": 30, "group_by": "vendor", "limit": 6}),
            ("purchases", "Open purchase orders", "list_purchase_orders", {"status": "OPEN", "days": 90, "limit": 5}),
            ("vendors", "Vendors", "vendor_list", {"limit": 5}),
            ("inventory", "Low-stock items", "inventory_status", {"low_stock_only": True, "limit": 8})]
    widgets = []
    for perm, title, tool, args in plan:
        if rbac.has(ctx.role, perm):
            r = _call(ctx, tool, args)
            widgets.append({"title": title, "columns": r["columns"], "rows": r["rows"]})
    return {"tenant": ctx.tenant_code, "role": ctx.role, "widgets": widgets}

STATIC = Path(__file__).resolve().parent.parent / "static"
app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
