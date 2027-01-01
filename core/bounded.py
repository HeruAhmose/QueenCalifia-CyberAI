"""A dictionary with a size limit, for state that grows with every new address seen."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Optional


class BoundedDict(OrderedDict):
    """Forgets the entry used longest ago once it is full.

    Reading or writing an entry counts as use, so do not do either while looping over it. With a
    ``factory`` it creates missing entries, like ``defaultdict``. The caller does the locking.
    """

    def __init__(self, limit: int, factory: Optional[Callable[[], Any]] = None,
                 on_evict: Optional[Callable[[Any, Any], None]] = None) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        super().__init__()
        self._limit, self._factory, self._on_evict = limit, factory, on_evict

    def __getitem__(self, key: Any) -> Any:
        if key in self:
            self.move_to_end(key)
            return super().__getitem__(key)
        if self._factory is None:
            raise KeyError(key)
        self[key] = value = self._factory()
        return value

    def get(self, key: Any, default: Any = None) -> Any:
        return self[key] if key in self else default

    def __setitem__(self, key: Any, value: Any) -> None:
        super().__setitem__(key, value)
        self.move_to_end(key)
        while len(self) > self._limit:
            old = next(iter(self))
            dropped = self.pop(old)
            if self._on_evict:
                self._on_evict(old, dropped)
