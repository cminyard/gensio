#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# Talk to a certauth server by hand, to send it things that the certauth
# client never sends.

# Message numbers
CLIENTHELLO = 1
CHALLENGE_RESPONSE = 3
PASSWORD = 5

# Element numbers
VERSION = 100
USERNAME = 101
CERTIFICATE = 105
RESULT = 106
PASSWORD_DATA = 108
DUMMY_DATA = 109
END = 200

def element(nr, data):
    return bytes([nr, len(data) >> 8, len(data) & 0xff]) + data

def message(nr, *elements):
    return bytes([nr]) + b"".join(elements) + bytes([END])

class CertauthServer:
    def __init__(self, o, accstr):
        self.name = accstr
        self.evq = OpEventQueue(o)
        self.o = o
        self.io = None
        gensios_enabled.check_iostr_gensios(accstr)
        self.acc = gensio.gensio_accepter(o, accstr, self)
        self.acc.startup()
        self.port = self.acc.control(gensio.GENSIO_CONTROL_DEPTH_FIRST,
                                     gensio.GENSIO_CONTROL_GET,
                                     gensio.GENSIO_ACC_CONTROL_LPORT, "0")

    def password_verify(self, acc, io, password):
        if password == "right":
            return 0
        return gensio.GE_CERTINVALID

    def new_connection(self, acc, io):
        self.io = io
        HandleData(self.o, None, io = io, name = "server")
        self.evq.enqueue(OpEvent("new_connection", self))

    def login(self, name, data, allowed):
        """Send all the data and see if the server lets us in or closes
        the connection."""
        print("  " + name)
        client = alloc_io(self.o, "tcp,localhost," + self.port,
                          evq = self.evq)
        client.handler.ignore_input = True
        client.read_cb_enable(True)
        client.handler.set_write_data(data)

        timeout = 10000
        while True:
            (ev, timeout) = self.evq.wait(timeout = timeout)
            if not ev or ev.op in ("new_connection", "close"):
                break
        if not ev:
            raise Exception("%s: No answer from the server" % name)
        if allowed and ev.op != "new_connection":
            raise Exception("%s: The login was refused" % name)
        if not allowed and ev.op != "close":
            raise Exception("%s: The login was not refused" % name)

        io_close((client, self.io), timeout = 10000, evq = self.evq)
        self.io = None
        self.evq.clear()

    def shutdown(self):
        self.acc.shutdown_s()
        self.acc = None

print("Test certauth messages")
server = CertauthServer(o,
        "certauth(allow-unencrypted,servercert=%s/cert.pem,enable-password),"
        "tcp,localhost,0" % keydir)

hello = message(CLIENTHELLO, element(VERSION, b"\0\4"),
                element(USERNAME, b"test1"))
nocert = message(CHALLENGE_RESPONSE, element(DUMMY_DATA, bytes(64)))

def password(s, *elements):
    return message(PASSWORD, element(PASSWORD_DATA, s + bytes(100 - len(s))),
                   *elements)

# Make sure that the messages here are right.
server.login("Right password", hello + nocert + password(b"right"), True)
server.login("Wrong password", hello + nocert + password(b"wrong"), False)

# Only the server sends a result.
result = element(RESULT, b"\0\1")
server.login("Result in the client hello",
             message(CLIENTHELLO, element(VERSION, b"\0\4"),
                     element(USERNAME, b"test1"), result) +
             nocert + password(b"wrong"), False)
server.login("Result in the challenge response",
             hello +
             message(CHALLENGE_RESPONSE, element(DUMMY_DATA, bytes(64)),
                     result) +
             password(b"wrong"), False)
server.login("Result in the password",
             hello + nocert + password(b"wrong", result), False)

# There is no challenge yet, so it is too early for the certificate.
cert = open("%s/clientcert.pem" % keydir, "rb").read()
server.login("Certificate in the client hello",
             message(CLIENTHELLO, element(VERSION, b"\0\4"),
                     element(USERNAME, b"test1"),
                     element(CERTIFICATE, cert)) +
             nocert + password(b"right"), False)

server.shutdown()
del server
del o
test_shutdown()
