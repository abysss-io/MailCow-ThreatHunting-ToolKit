-- Benign baseline for the demo sandbox: a small, healthy mailcow. Every row predates the incident window,
-- so the report shows what a hunt says about normal configuration next to what it says about the intrusion.
-- Domains are RFC 2606 names, addresses RFC 5737 documentation addresses. Password hashes are placeholders.

INSERT INTO domain (domain, description, aliases, mailboxes, defquota, maxquota, quota, active, created) VALUES
  ('example.org', 'Head office',    400, 50, 3072, 10240, 51200, 1, '2024-06-03 09:12:00'),
  ('example.net', 'Subsidiary',     100, 10, 3072, 10240, 20480, 1, '2024-09-17 14:40:00');

INSERT INTO admin (username, password, superadmin, active, created) VALUES
  ('admin', '{BLF-CRYPT}$2y$10$placeholderplaceholderplaceholderplaceholderplace', 1, 1, '2024-06-03 09:00:00');

INSERT INTO mailbox (username, password, name, local_part, domain, quota, attributes, active, created) VALUES
  ('alice@example.org',  '{BLF-CRYPT}x', 'Alice Martin',  'alice',  'example.org', 3221225472, '{"mailbox_format":"maildir:","recovery_email":""}', 1, '2024-06-03 09:20:00'),
  ('bob@example.org',    '{BLF-CRYPT}x', 'Bob Keller',    'bob',    'example.org', 3221225472, '{"mailbox_format":"maildir:","recovery_email":""}', 1, '2024-06-03 09:21:00'),
  ('sales@example.org',  '{BLF-CRYPT}x', 'Sales',         'sales',  'example.org', 3221225472, '{"mailbox_format":"maildir:","recovery_email":""}', 1, '2024-06-05 11:02:00'),
  ('it-ops@example.org', '{BLF-CRYPT}x', 'IT operations', 'it-ops', 'example.org', 3221225472, '{"mailbox_format":"maildir:","recovery_email":""}', 1, '2024-06-05 11:05:00'),
  ('carol@example.net',  '{BLF-CRYPT}x', 'Carol Weber',   'carol',  'example.net', 3221225472, '{"mailbox_format":"maildir:","recovery_email":""}', 1, '2024-09-17 14:45:00');

INSERT INTO alias (address, goto, domain, active, created) VALUES
  ('info@example.org',       'alice@example.org,bob@example.org', 'example.org', 1, '2024-06-03 09:30:00'),
  ('postmaster@example.org', 'it-ops@example.org',                'example.org', 1, '2024-06-03 09:30:00'),
  ('press@example.org',      'press-desk@agency.example.com',     'example.org', 1, '2025-02-11 10:15:00');

INSERT INTO domain_wide_footer (domain, html, plain) VALUES
  ('example.org', '<p>{= from_name =}<br>Example Org, 100% independent</p>', '{= from_name =}\nExample Org');

INSERT INTO api (api_key, description, allow_from, skip_ip_check, access, active, created) VALUES
  ('BASELINE0000AUTOMATION0000KEY0000000000', 'monitoring', '192.0.2.5', 0, 'ro', 1, '2024-07-01 08:00:00');

INSERT INTO app_passwd (name, mailbox, domain, password, active, created) VALUES
  ('Phone', 'bob@example.org', 'example.org', '{BLF-CRYPT}x', 1, '2024-08-12 17:31:00');

INSERT INTO imapsync_source (name, description, created_by, scope, host1, port1, enc1, active, created) VALUES
  ('Old provider', 'Migration of the subsidiary', 'admin', 'domain', 'imap.provider.example.com', 993, 'SSL', 1, '2024-09-17 15:00:00');
INSERT INTO imapsync (user2, source_id, user1, custom_params, mins_interval, active, created)
  SELECT 'carol@example.net', id, 'carol', '[{"o":"maxage","v":"30"}]', 1440, 0, '2024-09-17 15:05:00'
  FROM imapsync_source WHERE name = 'Old provider';

INSERT INTO sieve_filters (username, script_desc, script_name, script_data, filter_type, created) VALUES
  ('alice@example.org', 'Newsletters', 'active',
   'require ["fileinto"];\nif header :contains "list-id" "news" { fileinto "Newsletters"; }', 'prefilter', '2024-11-02 08:44:00');

INSERT INTO user_acl (username) VALUES
  ('alice@example.org'), ('bob@example.org'), ('sales@example.org'), ('it-ops@example.org'), ('carol@example.net');

INSERT INTO sasl_log (service, app_password, username, real_rip, datetime) VALUES
  ('imap', 0, 'alice@example.org', '192.0.2.10', NOW() - INTERVAL 3 DAY),
  ('smtp', 1, 'bob@example.org',   '192.0.2.11', NOW() - INTERVAL 2 DAY),
  ('imap', 0, 'carol@example.net', '192.0.2.12', NOW() - INTERVAL 1 DAY);
