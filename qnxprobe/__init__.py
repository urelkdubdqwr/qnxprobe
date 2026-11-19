"""qnxprobe - static real-time hazard scanner for QNX/embedded C projects."""

from .scan import Finding, scan_path, scan_source, RULES

__version__ = "1.0.0"
__all__ = ["Finding", "scan_path", "scan_source", "RULES", "__version__"]
