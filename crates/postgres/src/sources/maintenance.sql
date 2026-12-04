-- Fixed projection for permanent ordinary heaps. No identifiers, row values,
-- transaction IDs or unrestricted storage options leave the monitored database.
(select json_build_object(
  'filenode', q.relfilenode::bigint,
  'stats_reset', (select extract(epoch from stats_reset) * 1000000 from pg_catalog.pg_stat_database
                  where datname=current_database())::bigint,
  'track_counts', current_setting('track_counts')::boolean,
  'ordinary_enabled', current_setting('autovacuum')::boolean and
                      coalesce((opts->>'autovacuum_enabled')::boolean,true),
  'reltuples', greatest(q.reltuples,0),
  'pages', q.catalog_pages,
  'frozen_pages', q.frozen_pages,
  'xid_age', case when q.relfrozenxid::text::bigint >= 3 then age(q.relfrozenxid) end,
  'mxid_age', case when q.relminmxid::text::bigint > 0 then mxid_age(q.relminmxid) end,
  'xid_limit', least((opts->>'autovacuum_freeze_max_age')::int,current_setting('autovacuum_freeze_max_age')::int),
  'mxid_limit', least((opts->>'autovacuum_multixact_freeze_max_age')::int,current_setting('autovacuum_multixact_freeze_max_age')::int),
  'vacuum_base', coalesce((opts->>'autovacuum_vacuum_threshold')::int,current_setting('autovacuum_vacuum_threshold')::int),
  'vacuum_scale', coalesce((opts->>'autovacuum_vacuum_scale_factor')::real,current_setting('autovacuum_vacuum_scale_factor')::real),
  'vacuum_cap', coalesce((opts->>'autovacuum_vacuum_max_threshold')::int,current_setting('autovacuum_vacuum_max_threshold',true)::int),
  'insert_base', coalesce((opts->>'autovacuum_vacuum_insert_threshold')::int,current_setting('autovacuum_vacuum_insert_threshold')::int),
  'insert_scale', coalesce((opts->>'autovacuum_vacuum_insert_scale_factor')::real,current_setting('autovacuum_vacuum_insert_scale_factor')::real),
  'analyze_base', coalesce((opts->>'autovacuum_analyze_threshold')::int,current_setting('autovacuum_analyze_threshold')::int),
  'analyze_scale', coalesce((opts->>'autovacuum_analyze_scale_factor')::real,current_setting('autovacuum_analyze_scale_factor')::real)
)::text from (select jsonb_object_agg(option_name,option_value) as opts
              from pg_catalog.pg_options_to_table(q.reloptions)
              where option_name in ('autovacuum_enabled','autovacuum_freeze_max_age','autovacuum_multixact_freeze_max_age',
                'autovacuum_vacuum_threshold','autovacuum_vacuum_scale_factor','autovacuum_vacuum_max_threshold',
                'autovacuum_vacuum_insert_threshold','autovacuum_vacuum_insert_scale_factor',
                'autovacuum_analyze_threshold','autovacuum_analyze_scale_factor')) options)
