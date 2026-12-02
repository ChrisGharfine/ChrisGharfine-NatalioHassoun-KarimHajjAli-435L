# Chris Gharfine · Sprint 2 build and test evidence

## Assets

From `services/assets`, run `make build`.

```text
"C:/Users/Admin/ChrisGharfine-NatalioHassoun-KarimHajjAli-435L/.venv-chris/Scripts/python.exe" -c "from pybuilder.cli import main; raise SystemExit(main())"
Name                          Stmts   Miss  Cover   Missing
services\assets\__init__.py       0      0   100%
services\assets\build.py         20     20     0%   2-30
services\assets\main.py           2      2     0%   1-3
services\assets\models.py        16      0   100%
services\assets\routes.py        43      0   100%
services\assets\schemas.py       77      0   100%
services\assets\service.py       30      0   100%
TOTAL                           188     22    88%
163 passed, 1 warning in 21.54s
  Created wheel for chris-assets: filename=chris_assets-2.0.0-py3-none-any.whl size=20700 sha256=6b8252fc78d8f8abce729d7c91416d662375db75992be232e2449dbe16d8b389
BUILD SUCCESSFUL
               Tasks: test_service [26172 ms] package_service [2085 ms]
```

## Threat Intelligence

From `services/threats`, run `make build`.

```text
"C:/Users/Admin/ChrisGharfine-NatalioHassoun-KarimHajjAli-435L/.venv-chris/Scripts/python.exe" -c "from pybuilder.cli import main; raise SystemExit(main())"
Name                           Stmts   Miss  Cover   Missing
services\threats\__init__.py       0      0   100%
services\threats\build.py         20     20     0%   2-30
services\threats\main.py           2      2     0%   1-3
services\threats\models.py        14      0   100%
services\threats\routes.py        35      0   100%
services\threats\schemas.py       78      0   100%
services\threats\service.py       33      0   100%
TOTAL                            182     22    88%
138 passed, 1 warning in 18.85s
  Created wheel for chris-threats: filename=chris_threats-2.0.0-py3-none-any.whl size=20832 sha256=4725fe171f6241dcd0d39f3b181c4f2c842751ba53ea270f4543f86367ad7940
BUILD SUCCESSFUL
               Tasks: test_service [23131 ms] package_service [1837 ms]
```

## Reports

From `services/reports`, run `make build`.

```text
"C:/Users/Admin/ChrisGharfine-NatalioHassoun-KarimHajjAli-435L/.venv-chris/Scripts/python.exe" -c "from pybuilder.cli import main; raise SystemExit(main())"
Name                            Stmts   Miss  Cover   Missing
services\reports\__init__.py        0      0   100%
services\reports\build.py          20     20     0%   2-30
services\reports\client.py         52      0   100%
services\reports\contracts.py      95      0   100%
services\reports\main.py            2      2     0%   1-3
services\reports\routes.py         33      0   100%
services\reports\schemas.py        40      0   100%
services\reports\service.py        42      0   100%
TOTAL                             284     22    92%
181 passed, 1 warning in 3.22s
  Created wheel for chris-reports: filename=chris_reports-2.0.0-py3-none-any.whl size=25646 sha256=934341666203fe4a8b88c513a546efe1d06cba844eaaf1b4a0fd9b933aede847
BUILD SUCCESSFUL
               Tasks: test_service [6103 ms] package_service [1871 ms]
```

## Full regression run

Run `python -m pytest --confcutdir=tests/chris -q tests/chris` from the repository root.

```text
434 passed, 1 warning, 30 subtests passed in 29.89s
```
