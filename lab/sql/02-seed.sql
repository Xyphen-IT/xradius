INSERT INTO radcheck (username, attribute, op, value) VALUES
  ('alice', 'Cleartext-Password', ':=', 'wonderland'),
  ('alice', 'Simultaneous-Use', ':=', '1'),
  ('bob', 'Cleartext-Password', ':=', 'builder'),
  ('bob', 'Pool-Name', ':=', 'main'),
  ('carol', 'Auth-Type', ':=', 'Reject'),
  ('dave', 'Cleartext-Password', ':=', 'ethernet-only'),
  ('dave', 'NAS-Port-Type', '==', 'Ethernet');
INSERT INTO radreply (username, attribute, op, value) VALUES
  ('alice', 'Framed-IP-Address', '=', '192.0.2.10'),
  ('alice', 'Mikrotik-Rate-Limit', ':=', '10M/10M');
INSERT INTO radusergroup (username, groupname, priority) VALUES
  ('alice', 'gold', 1), ('alice', 'silver', 2), ('bob', 'gold', 1);
INSERT INTO radgroupreply (groupname, attribute, op, value) VALUES
  ('gold', 'Session-Timeout', '=', '3600'),
  ('gold', 'Idle-Timeout', ':=', '600'),
  -- '=' does not override alice's own Framed-IP-Address.
  ('silver', 'Framed-IP-Address', '=', '203.0.113.99');
INSERT INTO radippool (pool_name, framedipaddress, expiry_time)
  SELECT 'main', ('100.64.0.' || n)::inet, now() - interval '1 day' FROM generate_series(1, 20) n;

INSERT INTO subscribers (username, password, enabled, rate_up, rate_down, pool, qos_in, qos_out,
  service, sla_profile, sub_profile, address_list) VALUES
  ('sub1', 'p1', true, 20000, 100000, 'main', 'SILVER-IN', 'SILVER-OUT',
   'svc-100m(100000,20000)', 'sla-100m', 'residential', 'customers'),
  ('sub2', 'p2', false, 20000, 100000, 'main', NULL, NULL, NULL, NULL, NULL, NULL);
INSERT INTO lines (circuit_id, remote_id, rate_up, rate_down, ip) VALUES
  ('olt1 eth 1/1/1:100', 'ont-0001', 50000, 50000, '198.51.100.7');
