-- Shivizer ERP AI Copilot - prototype schema (MySQL 8 / MariaDB 10.5+)
-- Design: ONE shared schema with tenant_id on every business table (prototype).
-- Production target (per Shivit): separate MySQL database per client -> see ARCHITECTURE_SECURITY.md section 2.

DROP DATABASE IF EXISTS shivizer_copilot;
CREATE DATABASE shivizer_copilot CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE shivizer_copilot;

CREATE TABLE tenants (
  tenant_id   INT PRIMARY KEY AUTO_INCREMENT,
  code        VARCHAR(32)  NOT NULL UNIQUE,
  name        VARCHAR(120) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE users (
  user_id       INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id     INT          NOT NULL,
  email         VARCHAR(160) NOT NULL,
  full_name     VARCHAR(120) NOT NULL,
  role          ENUM('ADMIN','SALES','PURCHASE','VIEWER') NOT NULL,
  password_hash VARCHAR(255) NOT NULL,           -- pbkdf2_sha256$iters$salt$hash
  is_active     TINYINT(1)   NOT NULL DEFAULT 1,
  UNIQUE KEY uq_user_tenant_email (tenant_id, email),
  CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
) ENGINE=InnoDB;

CREATE TABLE vendors (
  vendor_id  INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id  INT          NOT NULL,
  name       VARCHAR(120) NOT NULL,
  city       VARCHAR(80),
  rating     DECIMAL(2,1),
  payment_terms_days INT  NOT NULL DEFAULT 30,
  KEY ix_vendors_tenant (tenant_id),
  CONSTRAINT fk_vendors_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
) ENGINE=InnoDB;

CREATE TABLE products (
  product_id    INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id     INT          NOT NULL,
  sku           VARCHAR(32)  NOT NULL,
  name          VARCHAR(120) NOT NULL,
  category      VARCHAR(60),
  unit_price    DECIMAL(12,2) NOT NULL,          -- selling price (SALES can see)
  cost_price    DECIMAL(12,2) NOT NULL,          -- purchase cost (ADMIN/PURCHASE only)
  stock_qty     INT          NOT NULL DEFAULT 0,
  reorder_level INT          NOT NULL DEFAULT 0,
  UNIQUE KEY uq_product_sku (tenant_id, sku),
  CONSTRAINT fk_products_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
) ENGINE=InnoDB;

CREATE TABLE sales_orders (
  order_id      INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id     INT          NOT NULL,
  customer_name VARCHAR(120) NOT NULL,
  product_id    INT          NOT NULL,
  quantity      INT          NOT NULL,
  unit_price    DECIMAL(12,2) NOT NULL,
  order_date    DATE         NOT NULL,
  status        ENUM('PENDING','SHIPPED','DELIVERED','CANCELLED') NOT NULL,
  KEY ix_sales_tenant_date (tenant_id, order_date),
  CONSTRAINT fk_sales_tenant  FOREIGN KEY (tenant_id)  REFERENCES tenants(tenant_id),
  CONSTRAINT fk_sales_product FOREIGN KEY (product_id) REFERENCES products(product_id)
) ENGINE=InnoDB;

CREATE TABLE purchase_orders (
  po_id         INT PRIMARY KEY AUTO_INCREMENT,
  tenant_id     INT          NOT NULL,
  vendor_id     INT          NOT NULL,
  product_id    INT          NOT NULL,
  quantity      INT          NOT NULL,
  unit_cost     DECIMAL(12,2) NOT NULL,
  order_date    DATE         NOT NULL,
  status        ENUM('OPEN','RECEIVED','CANCELLED') NOT NULL,
  KEY ix_po_tenant_date (tenant_id, order_date),
  CONSTRAINT fk_po_tenant  FOREIGN KEY (tenant_id)  REFERENCES tenants(tenant_id),
  CONSTRAINT fk_po_vendor  FOREIGN KEY (vendor_id)  REFERENCES vendors(vendor_id),
  CONSTRAINT fk_po_product FOREIGN KEY (product_id) REFERENCES products(product_id)
) ENGINE=InnoDB;

CREATE TABLE ai_audit_log (
  log_id     BIGINT PRIMARY KEY AUTO_INCREMENT,
  created_at TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  tenant_id  INT          NOT NULL,
  user_id    INT          NOT NULL,
  question   VARCHAR(1000) NOT NULL,
  tool_name  VARCHAR(60),
  tool_args  VARCHAR(1000),
  outcome    ENUM('OK','DENIED','REJECTED','ERROR') NOT NULL,
  flagged    TINYINT(1)   NOT NULL DEFAULT 0,     -- prompt-injection heuristic hit
  KEY ix_audit_tenant (tenant_id, created_at)
) ENGINE=InnoDB;

-- Least-privilege DB account used by the AI/API service: read business data, append-only audit log.
-- It cannot UPDATE/DELETE/DROP anything, so even a fully compromised query path cannot modify data.
CREATE USER IF NOT EXISTS 'copilot_app'@'%'         IDENTIFIED BY 'copilot_app_pw';
CREATE USER IF NOT EXISTS 'copilot_app'@'localhost' IDENTIFIED BY 'copilot_app_pw';
GRANT SELECT ON shivizer_copilot.* TO 'copilot_app'@'%';
GRANT SELECT ON shivizer_copilot.* TO 'copilot_app'@'localhost';
GRANT INSERT ON shivizer_copilot.ai_audit_log TO 'copilot_app'@'%';
GRANT INSERT ON shivizer_copilot.ai_audit_log TO 'copilot_app'@'localhost';
FLUSH PRIVILEGES;
