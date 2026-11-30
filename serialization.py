"""Turning database rows into JSON-ready dictionaries.

Two things need converting before a row can be handed to ``jsonify``:

* ``TIMESTAMPTZ`` values come back as aware ``datetime`` objects. Section 8
  requires timezone-aware ISO 8601 on the wire representing UTC, so they are
  normalised to UTC and serialised with an explicit offset.
* ``NUMERIC`` values come back as ``Decimal``, which is not JSON
  serialisable. The only one I store is the CVSS score, which is a number
  with one decimal place.

:author: Karim Hajj Ali
"""

from datetime import datetime, timezone
from decimal import Decimal


def to_utc_iso(value):
    """Render a datetime as timezone-aware ISO 8601 in UTC.

    A naive datetime would be ambiguous, so one is rejected rather than
    guessed at. Section 3 is explicit that naive values must be converted
    using their real original timezone, never relabelled as UTC.

    :param value: The value to render.
    :type value: datetime.datetime or NoneType
    :raises ValueError: If the datetime has no timezone.
    :return: ISO 8601 with an offset, or ``None``.
    :rtype: str or NoneType
    """
    if value is None:
        return None
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValueError(
            "refusing to serialise a naive datetime: its real timezone is "
            "unknown and assuming UTC would silently shift the time")
    return value.astimezone(timezone.utc).isoformat()


def utc_now():
    """Return the current time as an aware UTC datetime.

    :return: Now, in UTC.
    :rtype: datetime.datetime
    """
    return datetime.now(timezone.utc)


def jsonify_row(row):
    """Convert one database row into JSON-ready values.

    :param row: A row from psycopg's dict row factory.
    :type row: dict or NoneType
    :return: The same mapping with datetimes and decimals converted.
    :rtype: dict or NoneType
    """
    if row is None:
        return None

    output = {}
    for key, value in row.items():
        if isinstance(value, datetime):
            output[key] = to_utc_iso(value)
        elif isinstance(value, Decimal):
            output[key] = float(value)
        else:
            output[key] = value
    return output


def jsonify_rows(rows):
    """Convert a list of database rows.

    :param rows: Rows from a query.
    :type rows: list
    :return: One converted dictionary per row.
    :rtype: list
    """
    # Sprint II optimization. Profiling the notifications inbox showed
    # jsonify_row as the top function by own time: it ran isinstance twice
    # on every value of every row. All rows of one query share the same
    # columns and types, so find the datetime and Decimal columns once and
    # only touch those. A column that is NULL in early rows (read_date, for
    # example) is found as soon as some row has a value in it.
    if not rows:
        return []

    datetime_keys, decimal_keys = _converted_columns(rows)
    if not datetime_keys and not decimal_keys:
        return [dict(row) for row in rows]

    output = []
    for row in rows:
        converted = dict(row)
        for key in datetime_keys:
            value = converted[key]
            if value is not None:
                converted[key] = to_utc_iso(value)
        for key in decimal_keys:
            value = converted[key]
            if value is not None:
                converted[key] = float(value)
        output.append(converted)
    return output


def _converted_columns(rows):
    """Find which columns of a result set hold datetimes or Decimals.

    :param rows: Rows from one query, all with the same keys.
    :type rows: list
    :return: ``(datetime_keys, decimal_keys)``.
    :rtype: tuple
    """
    unresolved = set(rows[0].keys())
    datetime_keys, decimal_keys = [], []
    for row in rows:
        for key in list(unresolved):
            value = row[key]
            if value is None:
                continue
            unresolved.discard(key)
            if isinstance(value, datetime):
                datetime_keys.append(key)
            elif isinstance(value, Decimal):
                decimal_keys.append(key)
        if not unresolved:
            break
    return datetime_keys, decimal_keys
