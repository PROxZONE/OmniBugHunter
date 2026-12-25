"""Source code scanner: back end, front end, native code, build files, cloud files and phone apps."""

from .scan import CodeResult, live_targets, scan_code, scan_text

__all__ = ["CodeResult", "live_targets", "scan_code", "scan_text"]
