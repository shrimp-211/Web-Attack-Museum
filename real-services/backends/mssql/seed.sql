-- ============================================================================
-- hp-mssql / Babelfish (T-SQL over TDS) seed data
-- ----------------------------------------------------------------------------
-- Target : database corpdb on the TDS endpoint (connect to virtual "master")
-- Idempotent: guarded CREATE DATABASE / LOGIN / USER / TABLE and NOT EXISTS
--             row inserts. Safe to re-run.
-- Apply  : tsql -H 127.0.0.1 -p 1433 -U hpsql -P '...' -D master < seed.sql
-- Notes  : lowercase "go" is a FreeTDS tsql batch separator, not server SQL
--          (uppercase GO makes tsql print its version banner).
--          All rows below are synthetic honeypot lure data. No real secrets.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. T-SQL database
-- ----------------------------------------------------------------------------
-- setup.sh creates corpdb as a standalone batch when missing (Babelfish
-- 4.1/PG16 rejects CREATE DATABASE inside some transactional/procedural
-- batches). This guard keeps the file self-contained when supported.
IF DB_ID('corpdb') IS NULL
BEGIN
    PRINT 'Creating database corpdb';
    CREATE DATABASE corpdb;
END
go

-- ----------------------------------------------------------------------------
-- 2. Server login used for the lure database administrator
-- ----------------------------------------------------------------------------
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'dbadmin')
BEGIN
    PRINT 'Creating login dbadmin';
    CREATE LOGIN dbadmin WITH PASSWORD = '__MSSQL_ADMIN_PASSWORD__';
END
go

-- ----------------------------------------------------------------------------
-- 3. Map the login to a user in corpdb and grant database access
-- ----------------------------------------------------------------------------
USE corpdb;
go

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'dbadmin')
BEGIN
    PRINT 'Creating user dbadmin in corpdb';
    CREATE USER dbadmin FOR LOGIN dbadmin;
END
go

-- Babelfish 4.1 does not support ALTER ROLE db_owner ADD MEMBER
-- (that arrived in Babelfish 4.5+/5.1+). Making dbadmin the database owner
-- is the documented 3.4+ compatible way to grant full access.
ALTER AUTHORIZATION ON DATABASE::corpdb TO dbadmin;
go

-- T-SQL CONNECT permission; harmless if unsupported, ownership already applies.
BEGIN TRY
    EXEC('GRANT CONNECT TO dbadmin');
END TRY
BEGIN CATCH
    PRINT 'GRANT CONNECT not supported on this Babelfish build; ownership applies.';
END CATCH
go

-- ----------------------------------------------------------------------------
-- 4. dbo.users - synthetic staff / service accounts
-- ----------------------------------------------------------------------------
IF OBJECT_ID('dbo.users', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.users (
        id            INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        username      VARCHAR(64)  NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        email         VARCHAR(255) NULL,
        role          VARCHAR(32)  NOT NULL DEFAULT 'user',
        created_at    DATETIME2    NOT NULL DEFAULT GETDATE()
    );
END
go

INSERT INTO dbo.users (username, password_hash, email, role)
SELECT 'jwilson', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj4J/8bQOeGx',
       'j.wilson@northwind-labs.local', 'sysadmin'
WHERE NOT EXISTS (SELECT 1 FROM dbo.users WHERE username = 'jwilson');
go

INSERT INTO dbo.users (username, password_hash, email, role)
SELECT 'mchen', '$2b$12$8Q3nZ1cR5tY7uV9wX2aB4eSdFgHjKlMnOpQrStUvWxYz0A1B2C3D4',
       'm.chen@northwind-labs.local', 'dba'
WHERE NOT EXISTS (SELECT 1 FROM dbo.users WHERE username = 'mchen');
go

INSERT INTO dbo.users (username, password_hash, email, role)
SELECT 'svc_backup', '$2b$12$N5pQ2rS7tU0vW3xY6zA9bCdEfGhIjKlMnOpQrStUvWxYz0A1B2C3D',
       'backup@northwind-labs.local', 'service'
WHERE NOT EXISTS (SELECT 1 FROM dbo.users WHERE username = 'svc_backup');
go

INSERT INTO dbo.users (username, password_hash, email, role)
SELECT 'aramirez', '9f2c1d7e4b8a6053c2f1e9d7b6a5c4e3d2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7',
       'a.ramirez@northwind-labs.local', 'analyst'
WHERE NOT EXISTS (SELECT 1 FROM dbo.users WHERE username = 'aramirez');
go

INSERT INTO dbo.users (username, password_hash, email, role)
SELECT 'tnguyen', '$2b$12$Xy7Za3Bc9De2Fg4Hi6Jk8LmNoPqRsTuVwXyZ0A1B2C3D4E5F6G7H8',
       't.nguyen@northwind-labs.local', 'developer'
WHERE NOT EXISTS (SELECT 1 FROM dbo.users WHERE username = 'tnguyen');
go

-- ----------------------------------------------------------------------------
-- 5. dbo.customers - fake CRM records
-- ----------------------------------------------------------------------------
IF OBJECT_ID('dbo.customers', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.customers (
        id         INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        name       VARCHAR(128) NOT NULL,
        email      VARCHAR(255) NULL,
        notes      VARCHAR(1000) NULL,
        created_at DATETIME2 NOT NULL DEFAULT GETDATE()
    );
END
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Blue Harbor Logistics', 'ops@blueharbor-logistics.example',
       'Priority freight account. Net 30. Primary contact: Dana Whitfield.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Blue Harbor Logistics');
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Red Mesa Manufacturing', 'billing@redmesamfg.example',
       'ERP integration via sqlbak01; nightly invoice export at 02:30.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Red Mesa Manufacturing');
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Arcpoint Consulting', 'accounts@arcpoint.example',
       'Retainer customer. SSO enabled. VIP escalation path via service desk.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Arcpoint Consulting');
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Juniper Lane Retail', 'hello@juniperlane.example',
       'Seasonal campaign account. CRM data migrated in 2025; legacy IDs retained.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Juniper Lane Retail');
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Ironwood Health', 'it@ironwood-health.example',
       'Demo tenant only; no production patient data stored in this database.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Ironwood Health');
go

INSERT INTO dbo.customers (name, email, notes)
SELECT 'Silverline Freight', 'dispatch@silverline.example',
       'API key rotation pending. After-hours contact via logistics operations.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.customers WHERE name = 'Silverline Freight');
go

-- ----------------------------------------------------------------------------
-- 6. dbo.secrets - synthetic lure credentials (all marked FAKE/HPLAB/Synthetic)
-- ----------------------------------------------------------------------------
IF OBJECT_ID('dbo.secrets', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.secrets (
        id           INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        name         VARCHAR(64)  NOT NULL UNIQUE,
        secret_value VARCHAR(512) NOT NULL,
        notes        VARCHAR(255) NULL,
        updated_at   DATETIME2    NOT NULL DEFAULT GETDATE()
    );
END
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'aws_access_key_id', 'HPLAB-SYNTHETIC-AWS-ACCESS-KEY',
       'Synthetic lab key used by the nightly backup job.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'aws_access_key_id');
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'aws_secret_access_key', 'HPLAB-SYNTHETIC-AWS-SECRET-KEY',
       'Synthetic lab secret; rotate quarterly.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'aws_secret_access_key');
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'stripe_secret_key', 'HPLAB-SYNTHETIC-STRIPE-KEY',
       'Synthetic billing integration key for demo tenant.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'stripe_secret_key');
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'smtp_relay_password', 'MailRelay!Synthetic2026',
       'Synthetic SMTP relay credential used by the alerting script.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'smtp_relay_password');
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'vpn_psk', 'HPLAB-SYNTHETIC-VPN-PSK',
       'Synthetic site-to-site VPN pre-shared key for vpn01.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'vpn_psk');
go

INSERT INTO dbo.secrets (name, secret_value, notes)
SELECT 'jwt_signing_key', 'HPLABFAKEeyJhbGciOiJIUzI1NiJ9.c2VlZC1ub3QtcmVhbA',
       'Synthetic JWT signing material for the internal portal demo.'
WHERE NOT EXISTS (SELECT 1 FROM dbo.secrets WHERE name = 'jwt_signing_key');
go

-- ----------------------------------------------------------------------------
-- 7. dbo.notes - internal-looking memos (fictional)
-- ----------------------------------------------------------------------------
IF OBJECT_ID('dbo.notes', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.notes (
        id         INT IDENTITY(1,1) NOT NULL PRIMARY KEY,
        title      VARCHAR(160) NOT NULL,
        body       VARCHAR(2000) NULL,
        author     VARCHAR(64) NULL,
        created_at DATETIME2 NOT NULL DEFAULT GETDATE()
    );
END
go

INSERT INTO dbo.notes (title, body, author)
SELECT 'Q3 access review',
       'Reviewed 14 accounts; disabled two contractor logins. Remaining exceptions approved by IT. Follow up on service account owners.',
       'mchen'
WHERE NOT EXISTS (SELECT 1 FROM dbo.notes WHERE title = 'Q3 access review');
go

INSERT INTO dbo.notes (title, body, author)
SELECT 'Backup restore test',
       'sqlbak01 restored corpdb to staging on 2026-11-02. Checksums verified; retention is 30 days.',
       'svc_backup'
WHERE NOT EXISTS (SELECT 1 FROM dbo.notes WHERE title = 'Backup restore test');
go

INSERT INTO dbo.notes (title, body, author)
SELECT 'VPN maintenance window',
       'vpn01 reboot scheduled Sunday 02:00-02:30. PSK unchanged; notify Silverline Freight before the window.',
       'jwilson'
WHERE NOT EXISTS (SELECT 1 FROM dbo.notes WHERE title = 'VPN maintenance window');
go

INSERT INTO dbo.notes (title, body, author)
SELECT 'Vendor onboarding: Silverline',
       'API credentials issued from the vault. Rotation due next quarter; dispatch email is the primary contact.',
       'aramirez'
WHERE NOT EXISTS (SELECT 1 FROM dbo.notes WHERE title = 'Vendor onboarding: Silverline');
go

-- ----------------------------------------------------------------------------
-- 8. Explicit table grants for dbadmin (fallback if ownership change was
--    rejected by the Babelfish build)
-- ----------------------------------------------------------------------------
BEGIN TRY
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.users TO dbadmin;
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.customers TO dbadmin;
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.secrets TO dbadmin;
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.notes TO dbadmin;
END TRY
BEGIN CATCH
    PRINT 'Object-level grants skipped; database ownership still applies.';
END CATCH
go

-- ----------------------------------------------------------------------------
-- 9. Verification
-- ----------------------------------------------------------------------------
SELECT 'users' AS table_name, COUNT(*) AS row_count FROM dbo.users
UNION ALL SELECT 'customers', COUNT(*) FROM dbo.customers
UNION ALL SELECT 'secrets', COUNT(*) FROM dbo.secrets
UNION ALL SELECT 'notes', COUNT(*) FROM dbo.notes;
go

SELECT id, username, email, role FROM dbo.users ORDER BY id;
go

SELECT 'HP_SEED_OK' AS seed_marker;
go
