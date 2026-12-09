"""D3c0ix decoy services (PS03 item 1).

Every service under this package is a passive honeypot: it only accepts
connections/requests, logs structured `Event`s describing what it saw, and
responds with harmless/fake data. None of these services ever execute
received input, open outbound connections to anything other than the
local Redis stream, or forward traffic anywhere real.
"""
