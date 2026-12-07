"""EventBridge Scheduler expressions: validation and next-run computation.

Supports ``rate(N unit)`` and the six-field ``cron(min hour dom month dow year)``
with ``*``, ``?``, lists, ranges and ``/`` steps. ``L``, ``W`` and ``#`` are
rejected: the watchdog must be able to compute when the next run is due.
"""

import re
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

MIN_INTERVAL = timedelta(hours=1)
MAX_INTERVAL = timedelta(days=30)

RATE_PATTERN = re.compile(r'^rate\((\d{1,5}) (minute|minutes|hour|hours|day|days)\)$')
CRON_PATTERN = re.compile(r'^cron\(([^()]+)\)$')
_UNITS = {'minute': 60, 'minutes': 60, 'hour': 3600, 'hours': 3600, 'day': 86400, 'days': 86400}
_MONTHS = {name: index for index, name in enumerate(
    ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'], 1)}
# EventBridge: 1 = SUN ... 7 = SAT
_DAYS = {name: index for index, name in enumerate(['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT'], 1)}


class InvalidSchedule(ValueError):
    pass


def _zone(name):
    if not name or name == 'UTC':
        return timezone.utc
    if ZoneInfo is None:
        raise InvalidSchedule('time zones are not supported on this runtime')
    try:
        return ZoneInfo(name)
    except Exception as error:
        raise InvalidSchedule('unknown time zone {!r}'.format(name)) from error


def _field(text, low, high, names=None):
    if text in ('*', '?'):
        return set(range(low, high + 1))
    values = set()
    for part in text.split(','):
        step = 1
        if '/' in part:
            part, step_text = part.split('/', 1)
            if not step_text.isdigit() or int(step_text) < 1:
                raise InvalidSchedule('invalid step in {!r}'.format(text))
            step = int(step_text)
        if part in ('*', ''):
            start, end = low, high
        elif '-' in part:
            start_text, end_text = part.split('-', 1)
            start, end = _value(start_text, names), _value(end_text, names)
        else:
            start = _value(part, names)
            end = high if step > 1 else start
        if not (low <= start <= high and low <= end <= high) or start > end:
            raise InvalidSchedule('value out of range in {!r}'.format(text))
        values.update(range(start, end + 1, step))
    return values


def _value(text, names):
    text = text.upper()
    if names and text in names:
        return names[text]
    if not text.isdigit():
        raise InvalidSchedule('unsupported cron token {!r} (L, W and # are not supported)'.format(text))
    return int(text)


class Cron:
    def __init__(self, expression):
        match = CRON_PATTERN.fullmatch(expression)
        if match is None:
            raise InvalidSchedule('not a cron() expression')
        fields = match.group(1).split()
        if len(fields) != 6:
            raise InvalidSchedule('cron() needs six fields: minutes hours day-of-month month day-of-week year')
        minute, hour, dom, month, dow, year = fields
        if (dom == '?') == (dow == '?'):
            raise InvalidSchedule('cron() needs ? in exactly one of day-of-month and day-of-week')
        self.minutes = _field(minute, 0, 59)
        self.hours = _field(hour, 0, 23)
        self.dom = None if dom == '?' else _field(dom, 1, 31)
        self.months = _field(month, 1, 12, _MONTHS)
        self.dow = None if dow == '?' else _field(dow, 1, 7, _DAYS)
        self.years = _field(year, 1970, 2199)

    def _day_matches(self, moment):
        if self.dom is not None:
            return moment.day in self.dom
        # Python Monday=0 .. Sunday=6 -> EventBridge Sunday=1 .. Saturday=7
        return ((moment.weekday() + 1) % 7) + 1 in self.dow

    def next_after(self, moment, limit_days=400):
        candidate = (moment + timedelta(minutes=1)).replace(second=0, microsecond=0)
        end = moment + timedelta(days=limit_days)
        while candidate <= end:
            if candidate.year not in self.years:
                candidate = candidate.replace(month=1, day=1, hour=0, minute=0) \
                    .replace(year=candidate.year + 1)
                continue
            if candidate.month not in self.months or not self._day_matches(candidate):
                candidate = (candidate + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if candidate.hour not in self.hours:
                candidate = (candidate + timedelta(hours=1)).replace(minute=0)
                continue
            if candidate.minute not in self.minutes:
                candidate += timedelta(minutes=1)
                continue
            return candidate
        return None


def next_run(expression, timezone_name, after):
    """Next scheduled time strictly after ``after`` (aware datetime), in UTC."""
    rate = RATE_PATTERN.fullmatch(expression or '')
    if rate:
        return (after + timedelta(seconds=int(rate.group(1)) * _UNITS[rate.group(2)])).astimezone(timezone.utc)
    zone = _zone(timezone_name)
    local = after.astimezone(zone).replace(tzinfo=None)
    found = Cron(expression).next_after(local)
    if found is None:
        return None
    return found.replace(tzinfo=zone).astimezone(timezone.utc) if zone is not timezone.utc \
        else found.replace(tzinfo=timezone.utc)


def validate(expression, timezone_name=None, now=None):
    """Raise InvalidSchedule unless runs are 1 hour to 30 days apart."""
    if not isinstance(expression, str):
        raise InvalidSchedule('schedule.expression must be a string')
    _zone(timezone_name)
    rate = RATE_PATTERN.fullmatch(expression)
    if rate:
        if int(rate.group(1)) < 1:
            raise InvalidSchedule('rate must be positive')
        interval = timedelta(seconds=int(rate.group(1)) * _UNITS[rate.group(2)])
        if not MIN_INTERVAL <= interval <= MAX_INTERVAL:
            raise InvalidSchedule('runs must be 1 hour to 30 days apart')
        return
    if not expression.startswith('cron('):
        raise InvalidSchedule('only rate(...) and cron(...) are allowed')
    cron = Cron(expression)
    if len(cron.minutes) != 1:
        raise InvalidSchedule('cron() must fire at one fixed minute, at most hourly')
    start = (now or datetime.now(timezone.utc))
    times = []
    moment = start
    for _ in range(4):
        moment = next_run(expression, timezone_name, moment)
        if moment is None:
            break
        times.append(moment)
    if len(times) < 2:
        raise InvalidSchedule('cron() does not fire at least every 30 days')
    gaps = [later - earlier for earlier, later in zip(times, times[1:])]
    if times[0] - start > MAX_INTERVAL + timedelta(days=1) or any(
            not MIN_INTERVAL <= gap <= MAX_INTERVAL + timedelta(days=1) for gap in gaps):
        # +1 day: "the 1st of every month" is 31 days apart in long months.
        raise InvalidSchedule('runs must be 1 hour to 30 days apart')
