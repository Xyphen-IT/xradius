-- Lab schema: the columns xradius uses from the FreeRADIUS SQL schema (radcheck,
-- radreply, radusergroup, radgroupcheck, radgroupreply, radacct, radippool), plus
-- example billing tables for the isp-* presets.

CREATE TABLE radcheck (id serial PRIMARY KEY, username text NOT NULL DEFAULT '',
  attribute text NOT NULL DEFAULT '', op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL DEFAULT '');
CREATE TABLE radreply (id serial PRIMARY KEY, username text NOT NULL DEFAULT '',
  attribute text NOT NULL DEFAULT '', op varchar(2) NOT NULL DEFAULT '=', value text NOT NULL DEFAULT '');
CREATE TABLE radgroupcheck (id serial PRIMARY KEY, groupname text NOT NULL DEFAULT '',
  attribute text NOT NULL DEFAULT '', op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL DEFAULT '');
CREATE TABLE radgroupreply (id serial PRIMARY KEY, groupname text NOT NULL DEFAULT '',
  attribute text NOT NULL DEFAULT '', op varchar(2) NOT NULL DEFAULT '=', value text NOT NULL DEFAULT '');
CREATE TABLE radusergroup (id serial PRIMARY KEY, username text NOT NULL DEFAULT '',
  groupname text NOT NULL DEFAULT '', priority integer NOT NULL DEFAULT 0);
CREATE INDEX radcheck_username ON radcheck (username);
CREATE INDEX radreply_username ON radreply (username);
CREATE INDEX radusergroup_username ON radusergroup (username);

CREATE TABLE radacct (
  radacctid bigserial PRIMARY KEY,
  acctsessionid text NOT NULL,
  acctuniqueid text NOT NULL UNIQUE,
  username text, realm text,
  nasipaddress inet NOT NULL,
  nasportid text, nasporttype text,
  acctstarttime timestamptz, acctupdatetime timestamptz, acctstoptime timestamptz,
  acctinterval bigint, acctsessiontime bigint, acctauthentic text,
  connectinfo_start text, connectinfo_stop text,
  acctinputoctets bigint, acctoutputoctets bigint,
  calledstationid text, callingstationid text, acctterminatecause text,
  servicetype text, framedprotocol text, framedipaddress inet,
  framedinterfaceid text, class text);
CREATE INDEX radacct_active_user ON radacct (username) WHERE acctstoptime IS NULL;

CREATE TABLE radippool (
  id bigserial PRIMARY KEY,
  pool_name text NOT NULL,
  framedipaddress inet NOT NULL,
  nasipaddress text NOT NULL DEFAULT '',
  pool_key text NOT NULL DEFAULT '',
  calledstationid text NOT NULL DEFAULT '',
  callingstationid text NOT NULL DEFAULT '',
  expiry_time timestamp(0) without time zone NOT NULL DEFAULT now(),
  username text DEFAULT '');
CREATE INDEX radippool_poolname_expire ON radippool (pool_name, expiry_time);

-- Example billing tables for isp-pppoe / isp-ipoe-opt82.
CREATE TABLE subscribers (
  username text PRIMARY KEY, password text, enabled boolean NOT NULL DEFAULT true,
  rate_up integer, rate_down integer, pool text, ip inet, ipv6_prefix text,
  qos_in text, qos_out text, service text, sla_profile text, sub_profile text, address_list text);
CREATE TABLE lines (
  circuit_id text PRIMARY KEY, remote_id text, enabled boolean NOT NULL DEFAULT true,
  rate_up integer, rate_down integer, pool text, ip inet);
