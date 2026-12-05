import socket

import pytest


def test_conftest_blocks_external_connect_and_dns():
    s = socket.socket()
    with pytest.raises(AssertionError, match="non-loopback"):
        s.connect(("8.8.8.8", 53))
    s.close()
    with pytest.raises(AssertionError, match="DNS"):
        socket.getaddrinfo("example.com", 80)
