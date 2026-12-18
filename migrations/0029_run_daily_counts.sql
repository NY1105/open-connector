create table if not exists run_daily_counts (
  day text not null,
  service text not null,
  scope text not null default '',
  run_count integer not null default 0,
  primary key (day, service, scope)
);

create index if not exists run_daily_counts_scope_day_idx on run_daily_counts (scope, day);

insert into run_daily_counts (day, service, scope, run_count)
select substr(started_at, 1, 10), service, coalesce(scope, ''), count(*)
from runs
where service is not null
group by substr(started_at, 1, 10), service, coalesce(scope, '')
on conflict (day, service, scope) do nothing;
