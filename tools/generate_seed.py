"""Generates seed_data.sql (deterministic). Demo password for every user: Demo@12345
Usage: python tools/generate_seed.py > seed_data.sql"""
import hashlib, random, sys
sys.path.insert(0, ".")
from app.security import hash_password

random.seed(42)
PW = hash_password("Demo@12345", salt="demoseedsalt0001", iterations=120_000)

def q(s): return "'" + str(s).replace("'", "''") + "'"
out = ["USE shivizer_copilot;", "-- SYNTHETIC DEMO DATA ONLY. Demo password for all users: Demo@12345", ""]

tenants = [(1, "ACME", "Acme Industrial Supplies"), (2, "GLOBEX", "Globex Textiles Pvt Ltd")]
out.append("INSERT INTO tenants (tenant_id, code, name) VALUES " + ",".join(f"({a},{q(b)},{q(c)})" for a,b,c in tenants) + ";")

users = []
for tid, code in ((1, "acme"), (2, "globex")):
    for role, nm in (("ADMIN","Admin"),("SALES","Sales"),("PURCHASE","Purchase"),("VIEWER","Viewer")):
        users.append((tid, f"{role.lower()}@{code}.test", f"{nm} User ({code})", role))
out.append("INSERT INTO users (tenant_id,email,full_name,role,password_hash) VALUES\n" +
           ",\n".join(f"({t},{q(e)},{q(n)},{q(r)},{q(PW)})" for t,e,n,r in users) + ";")

catalog = {
 1: [("BLT-100","Hex Bolt M10","Fasteners",12,7),("NUT-200","Lock Nut M10","Fasteners",4,2),("BRG-300","Ball Bearing 6204","Bearings",180,120),
     ("DRL-400","Cordless Drill 18V","Tools",3200,2300),("WLD-500","Welding Rod 3.2mm","Consumables",95,60),("GLV-600","Safety Gloves","Safety",75,40),
     ("HLM-700","Safety Helmet","Safety",260,160),("PMP-800","Centrifugal Pump 1HP","Machinery",9800,7200)],
 2: [("FAB-101","Cotton Fabric 40s","Fabric",210,150),("FAB-102","Polyester Blend","Fabric",165,110),("THR-201","Thread Cone Poly","Yarn",48,30),
     ("DYE-301","Reactive Dye Red","Chemicals",620,440),("BTN-401","Shell Button 18L","Accessories",3,1.5),("ZIP-501","Metal Zipper 7in","Accessories",14,8),
     ("LBL-601","Woven Label","Accessories",2,0.8),("PKG-701","Poly Bag 12x16","Packaging",1.5,0.7)],
}
vendors = {
 1: [("Sharma Metals","Ludhiana",4.5,30),("Bharat Bearings Co","Pune",4.2,45),("SafeWorks India","Noida",3.9,15),("PowerTools Hub","Delhi",4.7,30)],
 2: [("Surat Textiles Mill","Surat",4.4,30),("Colorchem Dyes","Ahmedabad",4.0,21),("Trimline Accessories","Tirupur",3.8,30),("PackRight Pvt Ltd","Mumbai",4.6,45)],
}
customers = {1: ["Larsen Fabrication","Tata Projects Site 4","Mehta Workshop","Kumar Engineering","Gupta Hardware","Orion Infra"],
             2: ["Fab India Retail","Raymond Contract","Style Studio","Westside Sourcing","Local Tailors Assoc","Export House Delhi"]}
pid = 0; vid = 0; pmap = {}; vmap = {}
prod_rows = []; ven_rows = []
for tid in (1,2):
    vmap[tid] = []
    for n,c,r,t in vendors[tid]:
        vid += 1; vmap[tid].append(vid); ven_rows.append(f"({tid},{q(n)},{q(c)},{r},{t})")
    pmap[tid] = []
    for sku,name,cat,up,cp in catalog[tid]:
        pid += 1; pmap[tid].append((pid, up, cp))
        stock = random.choice([5,12,25,40,80,150,300,600]); reorder = random.choice([20,30,50,100])
        prod_rows.append(f"({tid},{q(sku)},{q(name)},{q(cat)},{up},{cp},{stock},{reorder})")
out.append("INSERT INTO vendors (tenant_id,name,city,rating,payment_terms_days) VALUES\n" + ",\n".join(ven_rows) + ";")
out.append("INSERT INTO products (tenant_id,sku,name,category,unit_price,cost_price,stock_qty,reorder_level) VALUES\n" + ",\n".join(prod_rows) + ";")

sales = []; pos = []
for tid in (1,2):
    for _ in range(70):
        p, up, cp = random.choice(pmap[tid])
        qty = random.choice([5,10,20,50,100,200]) if up < 500 else random.choice([1,2,3,5])
        d = random.randint(0, 150)
        st = random.choices(["DELIVERED","SHIPPED","PENDING","CANCELLED"], [60,15,18,7])[0]
        sales.append(f"({tid},{q(random.choice(customers[tid]))},{p},{qty},{up},DATE_SUB(CURDATE(), INTERVAL {d} DAY),{q(st)})")
    for _ in range(45):
        p, up, cp = random.choice(pmap[tid]); v = random.choice(vmap[tid])
        qty = random.choice([50,100,200,500]) if up < 500 else random.choice([2,5,10])
        d = random.randint(0, 150)
        st = random.choices(["RECEIVED","OPEN","CANCELLED"], [65,28,7])[0]
        pos.append(f"({tid},{v},{p},{qty},{cp},DATE_SUB(CURDATE(), INTERVAL {d} DAY),{q(st)})")
out.append("INSERT INTO sales_orders (tenant_id,customer_name,product_id,quantity,unit_price,order_date,status) VALUES\n" + ",\n".join(sales) + ";")
out.append("INSERT INTO purchase_orders (tenant_id,vendor_id,product_id,quantity,unit_cost,order_date,status) VALUES\n" + ",\n".join(pos) + ";")
print("\n".join(out))
