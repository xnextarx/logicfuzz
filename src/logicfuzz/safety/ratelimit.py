from __future__ import annotations

import asyncio
import time


class RateLimiter:
    """Espaciado mínimo entre peticiones (``rate`` por segundo).

    Con concurrencia las peticiones se serializan en la espera, no en la
    ejecución: N tareas que esperan salen a intervalos de 1/rate.
    """

    def __init__(self, rate: float, clock=time.monotonic, sleep=asyncio.sleep):
        if rate <= 0:
            raise ValueError("rate debe ser > 0")
        self.interval = 1.0 / rate
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = self._clock()
            delay = self._next - now
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            await self._sleep(delay)
