#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# Send relpkt packets by hand that a relpkt client never sends.

import struct

INIT = 0x10
RESEND = 0x30

def init_packet(window, size):
    return struct.pack(">BBBH", INIT, 0, window, size)

class RelpktServer:
    def __init__(self, o):
        self.o = o
        self.waiter = gensio.waiter(o)
        self.ios = []
        self.acc = gensio.gensio_accepter(o, "relpkt,udp,ipv4,127.0.0.1,0",
                                          self)
        self.acc.startup()
        self.port = self.acc.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_ACC_CONTROL_LPORT, "0")

    def new_connection(self, acc, io):
        self.ios.append(io)
        RelpktHandler(self.o, None, io = io, name = "server")
        self.waiter.wake()

    def connect(self, packet):
        io = alloc_io(self.o, "udp,ipv4,127.0.0.1," + self.port)
        io.write(packet, None)
        return io

    def wait(self, client):
        """Wait for a new connection, it must be from the given client."""
        if self.waiter.wait_timeout(1, 10000) == 0:
            raise Exception("Timed out waiting for a connection")
        port = client.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                              gensio.GENSIO_CONTROL_GET,
                              gensio.GENSIO_CONTROL_LPORT, "0")
        raddr = self.ios[-1].control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_CONTROL_RADDR, "0")
        if not raddr.endswith("," + port):
            raise Exception("Connection from the wrong client: " + raddr)
        return self.ios[-1]

class RelpktHandler(HandleData):
    def read_callback(self, io, err, buf, auxdata):
        io.read_cb_enable(False)
        self.read_err = err
        self.wake("read")
        return 0

print("Test relpkt with a maximum packet size of 0")
server = RelpktServer(o)
client1 = server.connect(init_packet(16, 0))
client2 = server.connect(init_packet(16, 123))
# The first client must be refused, so this is the second one.
io = server.wait(client2)

print("Test relpkt with a resend request in the wrong order")
for i in range(0, 3):
    io.write(b"a", None)
# Read the init response and the data, so all of it has been sent.
client2.handler.set_waitfor(bytes([2]) + b"a")
if client2.handler.wait_timeout(10000) == 0:
    raise Exception("Timed out waiting for the relpkt data")
io.read_cb_enable(True)
client2.write(bytes([RESEND, 2, 0]), None)
if io.handler.wait_timeout(10000) == 0:
    raise Exception("Timed out waiting for the protocol error")
if io.handler.read_err != "Protocol error":
    raise Exception("Wrong error from a bad resend request: %s" %
                    io.handler.read_err)

server.acc.shutdown_s()
io_close([client1, client2] + server.ios, timeout = 10000)
server.ios = []
server.acc = None
del server
del client1
del client2
del io
del o
test_shutdown()
