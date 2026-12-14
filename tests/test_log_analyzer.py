import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from log_analyzer import (  # noqa: E402
    count_failed_attempts_by_ip,
    detect_brute_force_in_time_window,
    find_failed_logins,
)


def pam_failure(minute, pid, ip="203.0.113.9"):
    return (
        f"Dec 14 10:{minute:02d}:00 server sshd[{pid}]: "
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 "
        f"euid=0 tty=ssh ruser= rhost={ip}  user=root\n"
    )


def failed_password(minute, pid, ip="203.0.113.9"):
    return (
        f"Dec 14 10:{minute:02d}:02 server sshd[{pid}]: "
        f"Failed password for root from {ip} port 52000 ssh2\n"
    )


class PamRhostTests(unittest.TestCase):
    def test_brute_force_is_detected_from_rhost_lines(self):
        records = find_failed_logins(
            [pam_failure(minute, 4000 + minute) for minute in range(5)]
        )

        self.assertEqual(
            detect_brute_force_in_time_window(records), ["203.0.113.9"]
        )

    def test_same_attempt_logged_twice_is_counted_once(self):
        records = find_failed_logins(
            [pam_failure(0, 4100), failed_password(0, 4100)]
        )

        self.assertEqual(
            count_failed_attempts_by_ip(records), {"203.0.113.9": 1}
        )

    def test_attempts_from_different_sessions_are_both_counted(self):
        records = find_failed_logins(
            [pam_failure(0, 4100), failed_password(1, 4101)]
        )

        self.assertEqual(
            count_failed_attempts_by_ip(records), {"203.0.113.9": 2}
        )


if __name__ == "__main__":
    unittest.main()
