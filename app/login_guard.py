from collections import OrderedDict, deque
from threading import Lock
from time import monotonic

from .security import password_hash

DUMMY_HASH = password_hash('certdesk timing check')
_attempts = OrderedDict()
_total = deque()
_lock = Lock()


def admit(login):
    """Учитывает попытку входа, если за последнюю минуту не исчерпаны общий и персональный лимиты."""
    with _lock:
        now = monotonic()
        while _total and _total[0] <= now - 60:
            _total.popleft()
        while _attempts and next(iter(_attempts.values()))[-1] <= now - 60:
            _attempts.popitem(last=False)
        if len(_total) >= 120:
            return False
        history = _attempts.setdefault(login, deque())
        while history and history[0] <= now - 60:
            history.popleft()
        if len(history) >= 10:
            return False
        history.append(now)
        _attempts.move_to_end(login)
        _total.append(now)
        return True
