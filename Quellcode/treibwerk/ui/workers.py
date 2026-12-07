"""Hintergrund-Worker-Threads (QThread) mit Live-Transfer- & Fortschrittssignalen."""

from __future__ import annotations

import traceback
from typing import Any, Callable

from PyQt6.QtCore import QThread, pyqtSignal


class BackgroundWorker(QThread):
    """Führt blockierende Kernfunktionen asynchron aus und meldet Fortschritt & Downloadgeschwindigkeit an die UI."""

    progress = pyqtSignal(str)
    transfer = pyqtSignal(object)
    finished_ok = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(
        self,
        fn: Callable[..., Any],
        *args: Any,
        pass_progress: bool = True,
        pass_transfer: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self._pass_progress = pass_progress
        self._pass_transfer = pass_transfer

    def run(self) -> None:
        try:
            kw = dict(self._kwargs)
            if self._pass_progress:
                kw["progress_cb"] = self.progress.emit
            if self._pass_transfer:
                kw["transfer_cb"] = self.transfer.emit
            result = self._fn(*self._args, **kw)
            self.finished_ok.emit(result)
        except Exception as exc:
            tb = traceback.format_exc()
            self.failed.emit(f"{exc}\n\n{tb}")
