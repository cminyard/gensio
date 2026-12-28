#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# Talk to a mux server by hand, to do things that a mux client never
# does.

import struct

class MuxServer:
    def __init__(self, o, accstr):
        self.o = o
        self.name = accstr
        self.evq = OpEventQueue(o)
        self.io = None
        gensios_enabled.check_iostr_gensios(accstr)
        self.acc = gensio.gensio_accepter(o, accstr, self)
        self.acc.startup()
        self.port = self.acc.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_ACC_CONTROL_LPORT, "0")
        self.client = alloc_io(o, "tcp,localhost," + self.port,
                               evq = self.evq)

    def new_connection(self, acc, io):
        self.io = io
        HandleData(self.o, None, io = io, name = "server")
        self.evq.enqueue(OpEvent("new_connection", self))

    def wait_connection(self):
        self.evq.wait_evs([OpEvent("new_connection", self)], timeout = 10000)

    def send_and_wait(self, data, response):
        """Send data to the server and wait for the given response."""
        self.client.handler.set_waitfor(response)
        self.client.write(data, None)
        self.evq.wait_evs([OpEvent("waitfor", self.client.handler)],
                          timeout = 10000)

    def shutdown(self):
        self.acc.shutdown_s()
        io_close((self.client, self.io), timeout = 10000, evq = self.evq)
        self.client = None
        self.io = None
        self.acc = None

mux_init = b"\x11\x00\x01\x00"

def new_channel(nr):
    # No service name.
    return b"\x22\x00" + struct.pack(">HIH", nr, 65536, 0)

def new_channel_error(nr, err):
    return b"\x33\x00" + struct.pack(">HIHH", nr, 0, 0, err)

print("Test an event from below with no mux channels")
server = MuxServer(o, "mux,telnet(rfc2217),tcp,localhost,0")
# Telnet WILL COM-PORT, then set the baud rate to 9600.  There is no
# channel that can take that event yet.
server.client.write(b"\xff\xfb\x2c" +
                    b"\xff\xfa\x2c\x01\x00\x00\x25\x80\xff\xf0" +
                    mux_init + new_channel(0), None)
server.wait_connection()
server.shutdown()

print("Test too many mux channels")
server = MuxServer(o, "mux(max_channels=1),tcp,localhost,0")
server.client.write(mux_init + new_channel(0), None)
server.wait_connection()
# The server has to refuse these and keep the connection.
for i in range(1, 4):
    server.send_and_wait(new_channel(i),
                         new_channel_error(i, gensio.GE_INUSE))
server.shutdown()

del server
del o
test_shutdown()
