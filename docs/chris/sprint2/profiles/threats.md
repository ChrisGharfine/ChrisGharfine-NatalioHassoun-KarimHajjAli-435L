# Chris Gharfine · Sprint 2 · Threat Intelligence profiling

## Before optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.1816015000003972,
    0.18056600000272738,
    0.18208869999944,
    0.17858299999352312,
    0.18137690000003204
  ],
  "median_seconds": 0.18137690000003204,
  "peak_mib": 37.49609375,
  "rss_growth_mib": 0.18359375,
  "plan": [],
  "python": "3.12.14"
}
```

### CPU profile

```text
         2659252 function calls in 0.743 seconds

   Ordered by: cumulative time
   List reduced from 42 to 20 due to restriction <20>

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.008    0.008    0.743    0.743 profile_sprint2.py:59(workload)
    16000    0.032    0.000    0.735    0.000 schemas.py:25(normalize_indicator)
    16000    0.038    0.000    0.682    0.000 core.py:732(encode)
    32000    0.022    0.000    0.593    0.000 core.py:524(alabel)
    32000    0.042    0.000    0.554    0.000 core.py:558(ulabel)
    32000    0.123    0.000    0.486    0.000 core.py:442(check_label)
   210250    0.117    0.000    0.208    0.000 intranges.py:40(intranges_contain)
    32000    0.044    0.000    0.064    0.000 core.py:170(check_bidi)
   210250    0.031    0.000    0.031    0.000 {built-in method _bisect.bisect_left}
   229125    0.031    0.000    0.031    0.000 intranges.py:36(_decode_range)
   370875    0.030    0.000    0.030    0.000 {built-in method builtins.len}
   210250    0.026    0.000    0.026    0.000 intranges.py:32(_encode_range)
    16000    0.011    0.000    0.025    0.000 core.py:637(uts46_remap)
    32000    0.015    0.000    0.025    0.000 core.py:309(check_hyphen_ok)
   210250    0.017    0.000    0.017    0.000 {built-in method unicodedata.bidirectional}
    64000    0.013    0.000    0.017    0.000 core.py:156(valid_string_length)
   210250    0.017    0.000    0.017    0.000 {built-in method builtins.ord}
    32000    0.011    0.000    0.016    0.000 core.py:327(check_nfc)
    80000    0.013    0.000    0.013    0.000 {method 'decode' of 'bytes' objects}
    32000    0.008    0.000    0.012    0.000 core.py:288(check_initial_combiner)
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 1.38444 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\.chris-runtime\sprint2\baseline\services\threats\schemas.py
Function: normalize_indicator at line 25

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    25                                           def normalize_indicator(kind: ThreatType, value: str) -> str:
    26     16000      41874.0      2.6      0.3      value = value.strip()
    27     16000      36737.0      2.3      0.3      if kind == ThreatType.IP_ADDRESS:
    28                                                   if "%" in value:
    29                                                       raise ValueError("Scoped IP addresses are not supported")
    30                                                   return str(ipaddress.ip_address(value))
    31     16000      31910.0      2.0      0.2      if kind == ThreatType.DOMAIN:
    32     16000      44876.0      2.8      0.3          if value.endswith(".."):
    33                                                       raise ValueError("Invalid domain indicator")
    34     16000      28887.0      1.8      0.2          try:
    35     16000   13469637.0    841.9     97.3              value = idna.encode(value.removesuffix("."), uts46=True, std3_rules=True).decode().lower()
    36                                                   except idna.IDNAError:
    37                                                       raise ValueError("Invalid domain indicator") from None
    38     16000      52213.0      3.3      0.4          labels = value.split(".")
    39     16000      52310.0      3.3      0.4          if len(value) > 253 or len(labels) < 2 or labels[-1].isdigit():
    40                                                       raise ValueError("A fully qualified domain is required")
    41     16000      85989.0      5.4      0.6          return value
    42                                               if kind == ThreatType.FILE_HASH:
    43                                                   if len(value) not in {32, 40, 64, 128} or not re.fullmatch(r"[0-9a-fA-F]+", value):
    44                                                       raise ValueError("Use an MD5, SHA-1, SHA-256, or SHA-512 hexadecimal digest")
    45                                                   return value.lower()
    46                                               return value
```

## After optimization

### Timing, memory, and query plan

```json
{
  "seconds": [
    0.01147770000534365,
    0.010763099999167025,
    0.010547199999564327,
    0.010589999998046551,
    0.010642899993399624
  ],
  "median_seconds": 0.010642899993399624,
  "peak_mib": 37.45703125,
  "rss_growth_mib": 0.1875,
  "plan": [],
  "python": "3.12.14"
}
```

### CPU profile

```text
         128002 function calls in 0.037 seconds

   Ordered by: cumulative time

   ncalls  tottime  percall  cumtime  percall filename:lineno(function)
        1    0.006    0.006    0.037    0.037 profile_sprint2.py:59(workload)
    16000    0.018    0.000    0.031    0.000 schemas.py:31(normalize_indicator)
    16000    0.003    0.000    0.003    0.000 {method 'split' of 'str' objects}
    32000    0.002    0.000    0.002    0.000 {built-in method builtins.len}
    16000    0.002    0.000    0.002    0.000 {method 'endswith' of 'str' objects}
    16000    0.002    0.000    0.002    0.000 {method 'removesuffix' of 'str' objects}
    16000    0.002    0.000    0.002    0.000 {method 'strip' of 'str' objects}
    16000    0.002    0.000    0.002    0.000 {method 'isdigit' of 'str' objects}
        1    0.000    0.000    0.000    0.000 {method 'disable' of '_lsprof.Profiler' objects}
```

### Line profile

```text
Timer unit: 1e-07 s

Total time: 0.0396807 s
File: C:\Users\Admin\ChrisGharfine-NatalioHassoun-KarimHajjAli-435L\services\threats\schemas.py
Function: normalize_indicator at line 31

Line #      Hits         Time  Per Hit   % Time  Line Contents
==============================================================
    31                                           def normalize_indicator(kind: ThreatType, value: str) -> str:
    32     16000      35257.0      2.2      8.9      value = value.strip()
    33     16000      34937.0      2.2      8.8      if kind == ThreatType.IP_ADDRESS:
    34                                                   if "%" in value:
    35                                                       raise ValueError("Scoped IP addresses are not supported")
    36                                                   return str(ipaddress.ip_address(value))
    37     16000      31573.0      2.0      8.0      if kind == ThreatType.DOMAIN:
    38     16000      42349.0      2.6     10.7          if value.endswith(".."):
    39                                                       raise ValueError("Invalid domain indicator")
    40     16000      27956.0      1.7      7.0          try:
    41     16000      52845.0      3.3     13.3              value = _ascii_domain(value.removesuffix("."))
    42                                                   except idna.IDNAError:
    43                                                       raise ValueError("Invalid domain indicator") from None
    44     16000      47226.0      3.0     11.9          labels = value.split(".")
    45     16000      44352.0      2.8     11.2          if len(value) > 253 or len(labels) < 2 or labels[-1].isdigit():
    46                                                       raise ValueError("A fully qualified domain is required")
    47     16000      80312.0      5.0     20.2          return value
    48                                               if kind == ThreatType.FILE_HASH:
    49                                                   if len(value) not in {32, 40, 64, 128} or not re.fullmatch(r"[0-9a-fA-F]+", value):
    50                                                       raise ValueError("Use an MD5, SHA-1, SHA-256, or SHA-512 hexadecimal digest")
    51                                                   return value.lower()
    52                                               return value
```
