"""The alert dispatcher and delivery outbox of schema V22, as released.

``dispatcher.py`` and ``outbox.py`` are ``sensor/src/squirrelops_home_sensor/
alerts/`` at commit 7f09bc9 (the last V22 sensor), byte for byte except that
the dispatcher imports this copy of the outbox (one import line, sorted
after the package's own). Upgrade tests run them on a
V22 database, with their own commits on a plain connection, to produce the
delivery rows a V22 sensor really left behind. Do not edit them.
"""
