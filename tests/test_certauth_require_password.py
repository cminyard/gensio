#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# With require-password a valid certificate is not enough, the password
# has to be right, too.

print("Test certauth require-password")
accopts = "CA=%s/clientcert.pem,require-password" % keydir
cert = "cert=%s/clientcert.pem,key=%s/clientkey.pem" % (keydir, keydir)

check_certauth_login(o, "Valid certificate, right password",
                     accopts, cert + ",enable-password,password=right", True,
                     expect_pw = "right", expect_pw_rv = 0)

for rv in (gensio.GE_CERTINVALID, gensio.GE_NOTSUP):
    check_certauth_login(o, "Valid certificate, wrong password (%d)" % rv,
                         accopts,
                         cert + ",enable-password,password=wrong", False,
                         expect_pw = "wrong", expect_pw_rv = rv)

# The password can't replace the certificate, not even with
# enable-password.
for (name, clicert) in (("No certificate", ""),
                        ("Unknown certificate", "cert=%s/cert.pem,key=%s/key.pem,"
                         % (keydir, keydir))):
    for opt in ("", ",enable-password"):
        check_certauth_login(o, name + ", right password" + opt, accopts + opt,
                             clicert + "enable-password,password=right", False,
                             expect_pw = "right", expect_pw_rv = 0)

del o
test_shutdown()
