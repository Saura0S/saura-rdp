#!/usr/bin/env python3
"""Entrypoint for the BionicRemote GUI application."""

from __future__ import annotations

import sys

from bionic_remote.gui import launch_gui


def main() -> int:
    return launch_gui()


if __name__ == "__main__":
    sys.exit(main())
