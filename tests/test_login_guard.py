import unittest
from unittest.mock import patch
from app import login_guard, service


class LoginGuardTests(unittest.TestCase):
    def setUp(self):
        """Настраивает очистку счётчиков попыток входа после теста."""
        self.addCleanup(login_guard._attempts.clear)
        self.addCleanup(login_guard._total.clear)

    def test_limit_and_expiry(self):
        """Проверяет ограничение попыток входа и его снятие по истечении минуты."""
        with patch.object(login_guard, 'monotonic', return_value=0):
            for attempt in range(10):
                self.assertTrue(login_guard.admit('alice'))
            self.assertFalse(login_guard.admit('alice'))
            self.assertTrue(login_guard.admit('bob'))
        with patch.object(login_guard, 'monotonic', return_value=60):
            self.assertTrue(login_guard.admit('alice'))

    def test_global_limit(self):
        """Проверяет общий предел попыток входа для разных пользователей."""
        for attempt in range(120):
            self.assertTrue(login_guard.admit(str(attempt)))
        self.assertFalse(login_guard.admit('new'))

    def test_missing_user_pays_password_cost(self):
        """Проверяет выполнение сравнения хешей даже для неизвестного пользователя."""
        with patch.object(service, 'matches', return_value=True) as matches:
            self.assertIsNone(service.login(lambda *args: [], {'login':'absent','password':'test'}))
            matches.assert_called_once_with('test', login_guard.DUMMY_HASH)
