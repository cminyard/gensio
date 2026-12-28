#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# A certauth client can be closed and opened again, and it still has the
# password and the 2-factor data from the gensio string.

class ReopenServer:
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

    def password_verify(self, acc, io, password):
        if password == "asdfasdf":
            return 0
        return gensio.GE_CERTINVALID

    def verify_2fa(self, acc, io, val):
        if val == "1234":
            return 0
        return gensio.GE_CERTINVALID

    def new_connection(self, acc, io):
        self.io = io
        HandleData(self.o, None, io = io, name = "server")
        self.waiter.wake()

    def shutdown(self):
        self.acc.shutdown_s()
        self.acc = None

print("Test opening a certauth client again")
server = ReopenServer(o, "certauth(enable-password,enable-2fa),"
                      "ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
                      (keydir, keydir))
client = alloc_io(o, "certauth(enable-password,password=asdfasdf,2fa=1234),"
                  "ssl(CA=%s/CA.pem),tcp,localhost,%s" %
                  (keydir, server.port), do_open = False)
for i in range(1, 4):
    print("  open %d" % i)
    client.open_s()
    if server.waiter.wait_timeout(1, 10000) == 0:
        raise Exception("Timed out waiting for connection %d" % i)
    do_test(client, server.io, timeout = 10000)
    client.read_cb_enable(False)
    client.close_s()
    io_close((server.io,), timeout = 10000)
    server.io = None

del client.handler.io
del client.handler
del client
server.shutdown()
del server
del o
test_shutdown()
