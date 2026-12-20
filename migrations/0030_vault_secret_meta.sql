alter table vault_secrets add column expires_at text;
alter table vault_secrets add column provider text;
alter table vault_secrets add column rotation_url text;
alter table vault_secrets add column last_rotated_at text;
alter table vault_secrets add column reminded_tier text;

create table connection_meta (
  connection_id text primary key,
  expires_at text,
  provider text,
  rotation_url text,
  last_rotated_at text,
  reminded_tier text,
  updated_at text
);

create table vault_cron_state (
  key text primary key,
  value text not null,
  updated_at text not null
);
