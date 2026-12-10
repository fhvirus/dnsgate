# Minor issues

Low priority. Nothing here affects behaviour; fix when touching the code nearby.

- `tests/test_fetch.py` reads the test server's port from `site._server.sockets`, a private
  aiohttp attribute that may change in any release. Use `runner.addresses[0][1]` instead.
