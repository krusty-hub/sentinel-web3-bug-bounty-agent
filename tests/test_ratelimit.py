import unittest

from sentinel.ratelimit import RateLimiter


class RateLimiterTests(unittest.TestCase):
    def test_wait_uses_injected_clock(self):
        now = [100.0]
        slept = []
        limiter = RateLimiter(
            min_interval=1.0,
            clock=lambda: now[0],
            sleeper=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)),
        )
        self.assertEqual(limiter.wait("a"), 0.0)
        now[0] += 0.25
        self.assertAlmostEqual(limiter.wait("a"), 0.75)
        self.assertEqual(slept, [0.75])
        # Different key is unaffected.
        self.assertEqual(limiter.wait("b"), 0.0)

    def test_try_acquire(self):
        now = [0.0]
        limiter = RateLimiter(min_interval=2.0, clock=lambda: now[0])
        self.assertTrue(limiter.try_acquire("x"))
        self.assertFalse(limiter.try_acquire("x"))
        now[0] += 2.0
        self.assertTrue(limiter.try_acquire("x"))


if __name__ == "__main__":
    unittest.main()
