#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# OpenSSL keeps its errors per thread.  An error from a certauth login
# must not be taken for an error of an ssl connection.

class SSLServer:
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

    def shutdown(self):
        self.acc.shutdown_s()
        self.acc = None

print("Test ssl with an error on another connection")
server = SSLServer(o, "ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
                   (keydir, keydir))
client = alloc_io(o, "ssl(CA=%s/CA.pem),tcp,localhost,%s" %
                  (keydir, server.port))
if server.waiter.wait_timeout(1, 10000) == 0:
    raise Exception("Timed out waiting for the connection")
do_test(client, server.io, timeout = 10000)

for (cert, key) in (("clientcert", "key"), ("clientrsacert", "badclientrsakey")):
    check_certauth_login(o, "%s with the wrong key" % cert,
                         "CA=%s/%s.pem" % (keydir, cert),
                         "cert=%s/%s.pem,key=%s/%s.pem" %
                         (keydir, cert, keydir, key), False)

    # The error, if any, comes after the first data.
    for i in range(3):
        do_test(client, server.io, timeout = 10000)
        do_test(server.io, client, timeout = 10000)
io_close((client, server.io), timeout = 10000)
server.io = None
server.shutdown()
del client
del server
del o
test_shutdown()
