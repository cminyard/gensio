#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# Data that a client sends before it answers the telnet negotiation is
# thrown away.  It must not get to the user, and it must not keep the
# server busy.

class TelnetServer:
    def __init__(self, o, accstr):
        self.o = o
        self.waiter = gensio.waiter(o)
        self.io = None
        gensios_enabled.check_iostr_gensios(accstr)
        self.acc = gensio.gensio_accepter(o, accstr, self)
        self.acc.startup()
        self.port = self.acc.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_ACC_CONTROL_LPORT, "0")

    def new_connection(self, acc, io):
        self.io = io
        HandleData(self.o, None, io = io, name = "server")
        self.waiter.wake()

def early_data(options, data):
    print("  telnet(%s)" % options)
    server = TelnetServer(o, "telnet(%s),tcp,localhost,0" % options)
    client = alloc_io(o, "tcp,localhost," + server.port)
    client.write(data + b"after", None)
    if server.waiter.wait_timeout(1, 10000) == 0:
        raise Exception("Timed out waiting for the connection")
    server.io.handler.set_compare("after")
    if server.io.handler.wait_timeout(10000) == 0:
        raise Exception("Timed out waiting for the data")
    server.acc.shutdown_s()
    io_close((client, server.io), timeout = 10000)
    server.io = None
    server.acc = None

NOP = b"\xff\xf1"
WILL_COM_PORT = b"\xff\xfb\x2c"
WILL_WINSIZE = b"\xff\xfb\x1f"

print("Test telnet data before the negotiation")
# The telnet code stops at each command, so this is handled in pieces.
early = b"a" + NOP + b"b" + NOP
early_data("rfc2217", early + WILL_COM_PORT)
early_data("winsize", early + WILL_WINSIZE)
early_data("rfc2217,winsize", early + WILL_COM_PORT + early + WILL_WINSIZE)

del o
test_shutdown()
