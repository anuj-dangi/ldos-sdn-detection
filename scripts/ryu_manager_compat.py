#!/usr/bin/env python3
"""Run ryu-manager with compatibility shims needed by Ryu 4.34."""

import sys
import os

# Add controller/ so p4_mitigation can be imported before Ryu starts.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_PROJECT_ROOT, "controller"))

import eventlet
eventlet.monkey_patch()

import eventlet.wsgi

if not hasattr(eventlet.wsgi, "ALREADY_HANDLED"):
    eventlet.wsgi.ALREADY_HANDLED = []

from ryu.cmd.manager import main


if __name__ == "__main__":
    sys.exit(main())
