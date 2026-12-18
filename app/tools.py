"""Whitelisted, parameterised data tools. This is the ONLY code that touches business tables for the AI/API.

Safety rules (each is covered by tests/test_security.py):
  * The LLM / caller never supplies SQL, table names, column names or tenant_id.
  * SQL is a fixed server-side template; the only variable parts are bound parameters, or identifiers
    chosen from a closed dict (e.g. group_by -> fixed expression).
  * EVERY table in EVERY query is filtered by `tenant_id = %s` bound from AuthContext (incl. joined tables).
  * Permission is checked per tool, and column-level (cost_price) per role, before the query runs.
  * Arguments are validated against a strict schema; unknown arguments are rejected, not ignored.
"""
import re
from dataclasses import dataclass, field
from . import config, db, rbac
from .auth import AuthContext

class ToolInvalid(Exception): ...
class ToolDenied(Exception): ...

_TEXT_RE = re.compile(r"^[\w .,&'\-/]{1,60}$")      # no quotes-as-syntax, semicolons, comments, parens...

def _like(s: str) -> str:
    return "%" + s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"

@dataclass
class Tool:
    name: str
    description: str
    permission: str
    params: dict = field(default_factory=dict)   # name -> {"type","enum","min","max","default"}
    build: callable = None

def _validate(tool: Tool, args: dict) -> dict:
    if not isinstance(args, dict):
        raise ToolInvalid("arguments must be an object")
    unknown = set(args) - set(tool.params)
    if unknown:
        raise ToolInvalid(f"unknown argument(s): {sorted(unknown)}")
    out = {}
    for name, spec in tool.params.items():
        v = args.get(name, spec.get("default"))
        if v is None:
            if spec.get("required"):
                raise ToolInvalid(f"missing argument: {name}")
            out[name] = None
            continue
        t = spec["type"]
        if t == "int":
            if isinstance(v, bool) or not isinstance(v, int):
                try: v = int(v)
                except (TypeError, ValueError): raise ToolInvalid(f"{name} must be an integer")
            if not spec["min"] <= v <= spec["max"]:
                raise ToolInvalid(f"{name} must be between {spec['min']} and {spec['max']}")
        elif t == "enum":
            if v not in spec["enum"]:
                raise ToolInvalid(f"{name} must be one of {spec['enum']}")
        elif t == "bool":
            if not isinstance(v, bool): raise ToolInvalid(f"{name} must be true/false")
        elif t == "text":
            if not isinstance(v, str) or not _TEXT_RE.match(v) or "--" in v:
                raise ToolInvalid(f"{name} has unsupported characters or length")
        out[name] = v
    return out

DAYS = {"type": "int", "min": 1, "max": 365, "default": 30}
LIMIT = {"type": "int", "min": 1, "max": config.MAX_ROWS, "default": 10}

# ---------------- sales ----------------
_SALES_GROUP = {"product": "p.name", "customer": "s.customer_name", "month": "DATE_FORMAT(s.order_date,'%%Y-%%m')", "status": "s.status"}

def _sales_summary(ctx, a):
    grp = _SALES_GROUP[a["group_by"]]
    excl = "" if a["group_by"] == "status" else "AND s.status <> 'CANCELLED'"
    order = "label ASC" if a["group_by"] == "month" else "revenue DESC"
    sql = (f"SELECT {grp} AS label, COUNT(*) AS orders, SUM(s.quantity) AS units, "
           f"ROUND(SUM(s.quantity*s.unit_price),2) AS revenue "
           f"FROM sales_orders s JOIN products p ON p.product_id=s.product_id AND p.tenant_id=s.tenant_id "
           f"WHERE s.tenant_id=%s AND s.order_date >= DATE_SUB(CURDATE(), INTERVAL %s DAY) {excl} "
           f"GROUP BY label ORDER BY {order} LIMIT %s")
    return sql, (ctx.tenant_id, a["days"], a["limit"])

def _list_sales(ctx, a):
    where, params = ["s.tenant_id=%s", "s.order_date >= DATE_SUB(CURDATE(), INTERVAL %s DAY)"], [ctx.tenant_id, a["days"]]
    if a["status"]: where.append("s.status=%s"); params.append(a["status"])
    if a["customer"]: where.append("s.customer_name LIKE %s"); params.append(_like(a["customer"]))
    sql = ("SELECT s.order_id, s.order_date, s.customer_name, p.name AS product, s.quantity, "
           "ROUND(s.quantity*s.unit_price,2) AS amount, s.status "
           "FROM sales_orders s JOIN products p ON p.product_id=s.product_id AND p.tenant_id=s.tenant_id "
           f"WHERE {' AND '.join(where)} ORDER BY s.order_date DESC, s.order_id DESC LIMIT %s")
    return sql, tuple(params + [a["limit"]])

def _get_sales_order(ctx, a):
    sql = ("SELECT s.order_id, s.order_date, s.customer_name, p.name AS product, s.quantity, "
           "ROUND(s.quantity*s.unit_price,2) AS amount, s.status "
           "FROM sales_orders s JOIN products p ON p.product_id=s.product_id AND p.tenant_id=s.tenant_id "
           "WHERE s.tenant_id=%s AND s.order_id=%s")
    return sql, (ctx.tenant_id, a["order_id"])

# ---------------- purchases / vendors ----------------
_PO_GROUP = {"vendor": "v.name", "product": "p.name", "month": "DATE_FORMAT(po.order_date,'%%Y-%%m')", "status": "po.status"}

def _purchase_summary(ctx, a):
    grp = _PO_GROUP[a["group_by"]]
    excl = "" if a["group_by"] == "status" else "AND po.status <> 'CANCELLED'"
    order = "label ASC" if a["group_by"] == "month" else "spend DESC"
    sql = (f"SELECT {grp} AS label, COUNT(*) AS orders, SUM(po.quantity) AS units, "
           f"ROUND(SUM(po.quantity*po.unit_cost),2) AS spend "
           f"FROM purchase_orders po "
           f"JOIN vendors v  ON v.vendor_id=po.vendor_id   AND v.tenant_id=po.tenant_id "
           f"JOIN products p ON p.product_id=po.product_id AND p.tenant_id=po.tenant_id "
           f"WHERE po.tenant_id=%s AND po.order_date >= DATE_SUB(CURDATE(), INTERVAL %s DAY) {excl} "
           f"GROUP BY label ORDER BY {order} LIMIT %s")
    return sql, (ctx.tenant_id, a["days"], a["limit"])

def _list_po(ctx, a):
    where, params = ["po.tenant_id=%s", "po.order_date >= DATE_SUB(CURDATE(), INTERVAL %s DAY)"], [ctx.tenant_id, a["days"]]
    if a["status"]: where.append("po.status=%s"); params.append(a["status"])
    if a["vendor"]: where.append("v.name LIKE %s"); params.append(_like(a["vendor"]))
    sql = ("SELECT po.po_id, po.order_date, v.name AS vendor, p.name AS product, po.quantity, "
           "ROUND(po.quantity*po.unit_cost,2) AS amount, po.status "
           "FROM purchase_orders po JOIN vendors v ON v.vendor_id=po.vendor_id AND v.tenant_id=po.tenant_id "
           "JOIN products p ON p.product_id=po.product_id AND p.tenant_id=po.tenant_id "
           f"WHERE {' AND '.join(where)} ORDER BY po.order_date DESC, po.po_id DESC LIMIT %s")
    return sql, tuple(params + [a["limit"]])

def _vendor_list(ctx, a):
    sql = ("SELECT v.name, v.city, v.rating, v.payment_terms_days, COALESCE(x.spend,0) AS total_spend, COALESCE(x.pos,0) AS po_count "
           "FROM vendors v LEFT JOIN (SELECT vendor_id, ROUND(SUM(quantity*unit_cost),2) AS spend, COUNT(*) AS pos "
           "FROM purchase_orders WHERE tenant_id=%s AND status<>'CANCELLED' GROUP BY vendor_id) x ON x.vendor_id=v.vendor_id "
           "WHERE v.tenant_id=%s ORDER BY total_spend DESC LIMIT %s")
    return sql, (ctx.tenant_id, ctx.tenant_id, a["limit"])

# ---------------- inventory ----------------
def _inventory(ctx, a):
    cols = "p.sku, p.name, p.category, p.stock_qty, p.reorder_level, p.unit_price"
    if rbac.has(ctx.role, "inventory_cost"):          # column-level restriction
        cols += ", p.cost_price"
    where, params = ["p.tenant_id=%s"], [ctx.tenant_id]
    if a["low_stock_only"]: where.append("p.stock_qty <= p.reorder_level")
    if a["product"]: where.append("(p.name LIKE %s OR p.sku LIKE %s)"); params += [_like(a["product"])] * 2
    sql = f"SELECT {cols} FROM products p WHERE {' AND '.join(where)} ORDER BY (p.stock_qty - p.reorder_level) ASC LIMIT %s"
    return sql, tuple(params + [a["limit"]])

STATUS_S = {"type": "enum", "enum": ["PENDING", "SHIPPED", "DELIVERED", "CANCELLED"]}
STATUS_P = {"type": "enum", "enum": ["OPEN", "RECEIVED", "CANCELLED"]}
TEXT = {"type": "text"}

REGISTRY: dict[str, Tool] = {t.name: t for t in [
    Tool("sales_summary", "Sales revenue/orders/units over the last N days, grouped by product, customer, month or status.", "sales",
         {"days": DAYS, "group_by": {"type": "enum", "enum": list(_SALES_GROUP), "default": "product"}, "limit": LIMIT}, _sales_summary),
    Tool("list_sales_orders", "List recent sales orders, optionally filtered by status or customer name.", "sales",
         {"days": DAYS, "status": STATUS_S, "customer": TEXT, "limit": LIMIT}, _list_sales),
    Tool("get_sales_order", "Fetch one sales order by its numeric id.", "sales",
         {"order_id": {"type": "int", "min": 1, "max": 2_000_000_000, "required": True}}, _get_sales_order),
    Tool("purchase_summary", "Purchase spend/orders/units over the last N days, grouped by vendor, product, month or status.", "purchases",
         {"days": DAYS, "group_by": {"type": "enum", "enum": list(_PO_GROUP), "default": "vendor"}, "limit": LIMIT}, _purchase_summary),
    Tool("list_purchase_orders", "List recent purchase orders, optionally filtered by status or vendor name.", "purchases",
         {"days": DAYS, "status": STATUS_P, "vendor": TEXT, "limit": LIMIT}, _list_po),
    Tool("vendor_list", "List vendors with rating, payment terms and total purchase spend.", "vendors",
         {"limit": LIMIT}, _vendor_list),
    Tool("inventory_status", "Current stock levels; can filter to low-stock items or search by product name/SKU.", "inventory",
         {"low_stock_only": {"type": "bool", "default": False}, "product": TEXT, "limit": LIMIT}, _inventory),
]}

def allowed_tools(role: str) -> list[Tool]:
    return [t for t in REGISTRY.values() if rbac.has(role, t.permission)]

def run_tool(ctx: AuthContext, name: str, args: dict | None) -> dict:
    tool = REGISTRY.get(name)
    if tool is None:
        raise ToolInvalid("unknown tool")
    if not rbac.has(ctx.role, tool.permission):                       # 1. authorisation BEFORE anything else
        raise ToolDenied(f"role {ctx.role} may not access {tool.permission} data")
    clean = _validate(tool, args or {})                               # 2. strict validation
    sql, params = tool.build(ctx, clean)                              # 3. fixed template + bound params (+tenant_id from ctx)
    rows = db.fetch(sql, params, read_only=True)                      # 4. read-only session, DB account is SELECT-only
    cols = list(rows[0].keys()) if rows else []
    return {"tool": name, "args": {k: v for k, v in clean.items() if v is not None}, "columns": cols, "rows": rows}
