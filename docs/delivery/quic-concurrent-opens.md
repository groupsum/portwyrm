# Concurrent QUIC opens

Run `uv run --frozen --group dev python -m pytest -q tests/runtime/test_quic_passthrough.py`.
The local suite passed 24 tests. The concurrent-open test checks that a second
upstream timeout leaves the public listener readable. The first-response
test checks downstream bytes, datagrams and server connection ID routing.
The router reports aggregate counts every 15 seconds when active. The slow
response counter is cumulative. Downstream counters cover the last interval.

On Windows, an ICMP port-unreachable error after five browser contexts
closed stopped the shared asyncio listener from receiving other clients'
packets. The listener now disables UDP connection resets on that socket.
The shared-listener test sends to a closed port and then checks that the
next healthy peer still reaches the router.

This is local runtime evidence for the opaque QUIC extension. Production
capacity and npmctl parity are outside this check.
