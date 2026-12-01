# Chris Gharfine · Sprint 2 · Reports profiling

## Before optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.024268299996037968,
    0.024223299995355774,
    0.024353500004508533,
    0.02388940000673756,
    0.027061399996455293
  ],
  "median_seconds": 0.024268299996037968,
  "peak_mib": 54.26953125,
  "rss_growth_mib": 0.984375,
  "plan": [],
  "python": "3.12.14"
}
```

### CPU profile

```text
         225060 function calls in 0.059 seconds

   Ordered by: cumulative time
   List reduced from 21 to 20 due to restriction <20>

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.000    0.000    0.059    0.059 profile_sprint2.py:75(workload)
        1    0.000    0.000    0.058    0.058 service.py:47(threats)
        1    0.021    0.021    0.031    0.031 {built-in method builtins.sorted}
        2    0.000    0.000    0.027    0.014 service.py:10(grouped)
        2    0.000    0.000    0.027    0.014 __init__.py:595(__init__)
        2    0.000    0.000    0.027    0.014 __init__.py:669(update)
        2    0.009    0.005    0.027    0.014 {built-in method _collections._count_elements}
    90002    0.011    0.000    0.018    0.000 service.py:11(<genexpr>)
    45000    0.010    0.000    0.010    0.000 service.py:49(<lambda>)
    90000    0.007    0.000    0.007    0.000 {built-in method builtins.getattr}
        1    0.000    0.000    0.000    0.000 {method 'disable' of '_lsprof.Profiler' objects}
        2    0.000    0.000    0.000    0.000 {built-in method builtins.isinstance}
        9    0.000    0.000    0.000    0.000 enum.py:202(__get__)
        2    0.000    0.000    0.000    0.000 enum.py:815(__iter__)
        2    0.000    0.000    0.000    0.000 <frozen abc>:117(__instancecheck__)
       11    0.000    0.000    0.000    0.000 enum.py:819(<genexpr>)
        2    0.000    0.000    0.000    0.000 {built-in method _abc._abc_instancecheck}
        9    0.000    0.000    0.000    0.000 enum.py:1291(value)
        1    0.000    0.000    0.000    0.000 {built-in method builtins.len}
        7    0.000    0.000    0.000    0.000 __init__.py:609(__missing__)
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 0.0686746 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\.chris-runtime\sprint2\baseline\services\reports\service.py
Function: ReportService.threats at line 47

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    47                                               def threats(self):
    48         1         38.0     38.0      0.0          records = self.sources.fetch("threats")
    49         1     420056.0 420056.0     61.2          recent = sorted(records, key=lambda item: (item.date_added, item.id), reverse=True)
    50         1         16.0     16.0      0.0          return {
    51         1         27.0     27.0      0.0              "total_threats": len(records),
    52         1     133900.0 133900.0     19.5              "threats_by_severity": grouped(records, "severity", Severity),
    53         1     132676.0 132676.0     19.3              "threats_by_type": grouped(records, "threat_type", ThreatType),
    54         1         33.0     33.0      0.0              "recent_threats": recent[:self.settings.recent_limit],
    55                                                   }
```

## After optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.01719500000035623,
    0.015350599998782855,
    0.016219199998886324,
    0.014353500002471264,
    0.01623690000269562
  ],
  "median_seconds": 0.016219199998886324,
  "peak_mib": 51.24609375,
  "rss_growth_mib": 0.19140625,
  "plan": [],
  "python": "3.12.14"
}
```

### CPU profile

```text
         225166 function calls in 0.045 seconds

   Ordered by: cumulative time
   List reduced from 25 to 20 due to restriction <20>

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.000    0.000    0.045    0.045 profile_sprint2.py:75(workload)
        1    0.000    0.000    0.045    0.045 service.py:60(threats)
        2    0.000    0.000    0.029    0.014 service.py:11(grouped)
        2    0.000    0.000    0.028    0.014 __init__.py:595(__init__)
        2    0.000    0.000    0.028    0.014 __init__.py:669(update)
        2    0.010    0.005    0.028    0.014 {built-in method _collections._count_elements}
    90002    0.012    0.000    0.019    0.000 service.py:12(<genexpr>)
        1    0.008    0.008    0.016    0.016 heapq.py:523(nlargest)
    45000    0.008    0.000    0.008    0.000 service.py:62(<lambda>)
    90000    0.007    0.000    0.007    0.000 {built-in method builtins.getattr}
      102    0.000    0.000    0.000    0.000 {built-in method _heapq.heapreplace}
        1    0.000    0.000    0.000    0.000 {method 'disable' of '_lsprof.Profiler' objects}
        2    0.000    0.000    0.000    0.000 {built-in method builtins.isinstance}
        9    0.000    0.000    0.000    0.000 enum.py:202(__get__)
        1    0.000    0.000    0.000    0.000 {built-in method _heapq.heapify}
        2    0.000    0.000    0.000    0.000 enum.py:815(__iter__)
        2    0.000    0.000    0.000    0.000 <frozen abc>:117(__instancecheck__)
       11    0.000    0.000    0.000    0.000 enum.py:819(<genexpr>)
        9    0.000    0.000    0.000    0.000 enum.py:1291(value)
        2    0.000    0.000    0.000    0.000 {built-in method _abc._abc_instancecheck}
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 0.0765387 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\services\reports\service.py
Function: ReportService.threats at line 60

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    60                                               def threats(self):
    61         1         50.0     50.0      0.0          records = self.sources.fetch("threats")
    62         1     490250.0 490250.0     64.1          recent = nlargest(self.settings.recent_limit, records, key=lambda item: (item.date_added, item.id))
    63         1         17.0     17.0      0.0          return {
    64         1         24.0     24.0      0.0              "total_threats": len(records),
    65         1     137229.0 137229.0     17.9              "threats_by_severity": grouped(records, "severity", Severity),
    66         1     137813.0 137813.0     18.0              "threats_by_type": grouped(records, "threat_type", ThreatType),
    67         1          4.0      4.0      0.0              "recent_threats": recent,
    68                                                   }
```
