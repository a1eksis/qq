def suites(c):
    return [("test_async_timer_window", [*c.both, "--virtual-clock"])]
