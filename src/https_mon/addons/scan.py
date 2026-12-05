from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass
class ScanAddon:
    emit: Callable[[str], None]
    show_status: bool = True

    def response(self, flow: object) -> None:
        request = flow.request
        response = flow.response
        if response is None:
            return

        line = f"scan {request.method} {request.host} {request.url}"
        if self.show_status:
            line = f"{line} -> {response.status_code}"
        self.emit(line)
