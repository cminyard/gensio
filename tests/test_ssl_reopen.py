#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# If the ssl negotiation fails, the gensio is closed and can be opened
# again.

class BadServer:
    """Something that accepts connections but does not talk ssl."""
    def __init__(self, o):
        self.o = o
        self.ios = []
        self.acc = gensio.gensio_accepter(o, "tcp,localhost,0", self)
        self.acc.startup()
        self.port = self.acc.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_ACC_CONTROL_LPORT, "0")

    def new_connection(self, acc, io):
        self.ios.append(io)
        HandleData(self.o, None, io = io, name = "server")
        io.write("This is not ssl\n", None)

print("Test opening ssl again after a failed open")
server = BadServer(o)
client = alloc_io(o, "ssl(CA=%s/CA.pem),tcp,localhost,%s" %
                  (keydir, server.port), do_open = False)
for i in range(1, 4):
    try:
        client.open_s()
    except Exception as E:
        print("  open %d: %s" % (i, str(E)))
        if len(server.ios) != i:
            raise Exception("Open %d did not connect: %s" % (i, str(E)))
    else:
        raise Exception("The ssl open did not fail")

del client.handler.io
del client.handler
del client
server.acc.shutdown_s()
io_close(server.ios, timeout = 10000)
server.ios = []
server.acc = None
del server
del o
test_shutdown()
