# Chris Gharfine · Sprint 2 · Assets profiling

## Before optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.344656400004169,
    0.3512369000018225,
    0.3491578999964986,
    0.3573432999983197,
    0.345417800002906
  ],
  "median_seconds": 0.3491578999964986,
  "peak_mib": 78.1015625,
  "rss_growth_mib": 0.26171875,
  "plan": [
    "Sort  (cost=2402.35..2402.39 rows=17 width=113)",
    "  Sort Key: id",
    "  ->  Seq Scan on assets  (cost=0.00..2402.00 rows=17 width=113)",
    "        Filter: (status = 'inactive'::text)"
  ],
  "python": "3.12.14"
}
```

### CPU profile

```text
         26962 function calls (26602 primitive calls) in 0.413 seconds

   Ordered by: cumulative time
   List reduced from 236 to 20 due to restriction <20>

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.001    0.001    0.413    0.413 profile_sprint2.py:49(workload)
       40    0.000    0.000    0.412    0.010 service.py:33(search)
       40    0.001    0.000    0.407    0.010 repository.py:20(all)
       40    0.000    0.000    0.396    0.010 session.py:2452(scalars)
       40    0.000    0.000    0.396    0.010 session.py:2141(_execute_internal)
       40    0.000    0.000    0.394    0.010 context.py:296(orm_execute_statement)
       40    0.000    0.000    0.391    0.010 base.py:1384(execute)
       40    0.000    0.000    0.391    0.010 elements.py:517(_execute_on_connection)
       40    0.000    0.000    0.391    0.010 base.py:1600(_execute_clauseelement)
       40    0.000    0.000    0.386    0.010 base.py:1800(_execute_context)
       40    0.000    0.000    0.385    0.010 base.py:1859(_exec_single_context)
       40    0.000    0.000    0.381    0.010 default.py:963(do_execute)
       40    0.000    0.000    0.381    0.010 cursor.py:100(execute)
       40    0.000    0.000    0.381    0.010 connection.py:479(wait)
       40    0.000    0.000    0.381    0.010 waiting.py:329(wait_select)
       40    0.373    0.009    0.373    0.009 {built-in method select.select}
      840    0.000    0.000    0.008    0.000 result.py:565(iterrows)
       80    0.000    0.000    0.007    0.000 loading.py:208(chunks)
       80    0.000    0.000    0.007    0.000 _cursor_base.py:195(_execute_gen)
      800    0.002    0.000    0.006    0.000 loading.py:1068(_instance)
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 0.398155 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\.chris-runtime\sprint2\baseline\services\assets\service.py
Function: AssetService.search at line 33

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    33                                               def search(self, filters):
    34        40        189.0      4.7      0.0          conditions = []
    35        80       8613.0    107.7      0.2          for key, value in filters.model_dump(mode="json", exclude_none=True).items():
    36        40        895.0     22.4      0.0              column = getattr(Asset, key)
    37        80        429.0      5.4      0.0              conditions.append(column.icontains(value, autoescape=True) if key in {"name", "department"}
    38        40      46408.0   1160.2      1.2                                else column == value)
    39        40    3925012.0  98125.3     98.6          return self.repository.all(*conditions)
```

## After optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.035207100001571234,
    0.039663499999733176,
    0.044860400004836265,
    0.0559066999994684,
    0.07109430000127759
  ],
  "median_seconds": 0.044860400004836265,
  "peak_mib": 76.55859375,
  "rss_growth_mib": 0.17578125,
  "plan": [
    "Index Scan using ix_assets_status_id on assets  (cost=0.42..42.05 rows=20 width=113)",
    "  Index Cond: (status = 'inactive'::text)"
  ],
  "python": "3.12.14"
}
```

### CPU profile

```text
         26962 function calls (26602 primitive calls) in 0.078 seconds

   Ordered by: cumulative time
   List reduced from 236 to 20 due to restriction <20>

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.001    0.001    0.079    0.079 profile_sprint2.py:49(workload)
       40    0.000    0.000    0.077    0.002 service.py:33(search)
       40    0.001    0.000    0.071    0.002 repository.py:20(all)
       40    0.000    0.000    0.059    0.001 session.py:2452(scalars)
       40    0.000    0.000    0.059    0.001 session.py:2141(_execute_internal)
       40    0.000    0.000    0.057    0.001 context.py:296(orm_execute_statement)
       40    0.000    0.000    0.054    0.001 base.py:1384(execute)
       40    0.000    0.000    0.054    0.001 elements.py:517(_execute_on_connection)
       40    0.000    0.000    0.054    0.001 base.py:1600(_execute_clauseelement)
       40    0.000    0.000    0.049    0.001 base.py:1800(_execute_context)
       40    0.000    0.000    0.047    0.001 base.py:1859(_exec_single_context)
       40    0.000    0.000    0.044    0.001 default.py:963(do_execute)
       40    0.000    0.000    0.044    0.001 cursor.py:100(execute)
       40    0.000    0.000    0.044    0.001 connection.py:479(wait)
       40    0.000    0.000    0.043    0.001 waiting.py:329(wait_select)
       40    0.036    0.001    0.036    0.001 {built-in method select.select}
      840    0.000    0.000    0.008    0.000 result.py:565(iterrows)
       80    0.000    0.000    0.007    0.000 loading.py:208(chunks)
       80    0.000    0.000    0.007    0.000 _cursor_base.py:195(_execute_gen)
      800    0.002    0.000    0.006    0.000 loading.py:1068(_instance)
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 0.120738 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\services\assets\service.py
Function: AssetService.search at line 33

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    33                                               def search(self, filters):
    34        40        326.0      8.2      0.0          conditions = []
    35        80      10820.0    135.2      0.9          for key, value in filters.model_dump(mode="json", exclude_none=True).items():
    36        40       1373.0     34.3      0.1              column = getattr(Asset, key)
    37        80        526.0      6.6      0.0              conditions.append(column.icontains(value, autoescape=True) if key in {"name", "department"}
    38        40      67166.0   1679.2      5.6                                else column == value)
    39        40    1127174.0  28179.3     93.4          return self.repository.all(*conditions)
```
