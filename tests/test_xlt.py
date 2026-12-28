#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# If xlt holds its lock when it calls the user, this never ends.
if hasattr(signal, "alarm"):
    signal.alarm(30)

class EchoHandler(HandleData):
    """Write the data back directly from the read callback."""
    def read_callback(self, io, err, buf, auxdata):
        if err:
            io.read_cb_enable(False)
            return 0
        return io.write(buf, None)

def do_echo_test(io1, io2):
    h = EchoHandler(o, None, io = io2, name = "echo")
    io2.read_cb_enable(True)
    test_dataxfer(io1, io1, "This is a test string!", timeout = 10000)
    io2.read_cb_enable(False)
    print("  Success!")

def do_xlt_test(io1, io2):
    io1.handler.set_write_data("a\nb\n")
    io2.handler.set_compare("a\rb\r")
    if io2.handler.wait_timeout(10000) == 0:
        raise Exception("Timed out waiting for the translated data")
    print("  Success!")

print("Test xlt translation")
TestAccept(o, "tcp,localhost,", "xlt(nlcr),tcp,localhost,0", do_xlt_test)
print("Test xlt data transfer")
TestAccept(o, "xlt,tcp,localhost,", "xlt,tcp,localhost,0", do_small_test)
print("Test writing from the read callback of xlt")
TestAccept(o, "tcp,localhost,", "xlt,tcp,localhost,0", do_echo_test)

del o
test_shutdown()
