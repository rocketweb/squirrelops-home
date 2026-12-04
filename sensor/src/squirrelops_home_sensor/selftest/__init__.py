"""Tripwire self-test: prove that a decoy connection still becomes an alert.

Control surface. Nothing in this package may be imported by a decoy
listener, emulator, guest, or Scout: the bytes and timing a decoy returns to
a self-test probe must be identical to what any other client gets. The probe
is recognised only in the alert handler, after the decoy has responded.
"""
