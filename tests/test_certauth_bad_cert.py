#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# Check clients whose certificate can't be used for the login.

print("Test certauth with certificates that are not valid")
goodcert = "cert=%s/clientcert.pem,key=%s/clientkey.pem" % (keydir, keydir)
wrongkey = "cert=%s/clientcert.pem,key=%s/key.pem" % (keydir, keydir)
unknown = "cert=%s/cert.pem,key=%s/key.pem" % (keydir, keydir)
unknown_pw = unknown + ",enable-password,password=pw"
CA = "CA=%s/clientcert.pem" % keydir

# The application accepts the certificate itself, but that is only worth
# something if the client has the key.
check_certauth_login(o, "Accepted by the application, right key",
                     "", goodcert, True, precert_rv = 0)
check_certauth_login(o, "Accepted by the application, wrong key",
                     "", wrongkey, False, precert_rv = 0)

# The password is still good if the certificate is not known.
check_certauth_login(o, "Unknown certificate, right password",
                     CA + ",enable-password", unknown_pw, True,
                     expect_pw = "pw", expect_pw_rv = 0)
check_certauth_login(o, "Unknown certificate, wrong password",
                     CA + ",enable-password", unknown_pw, False,
                     expect_pw = "pw", expect_pw_rv = gensio.GE_CERTINVALID)
check_certauth_login(o, "Unknown certificate, passwords not enabled",
                     CA, unknown_pw, False,
                     expect_pw = "pw", expect_pw_rv = 0)

# allow-authfail lets the application see connections that did not
# authenticate, but not the ones that it rejected.
check_certauth_login(o, "Unknown certificate, allow-authfail",
                     CA + ",allow-authfail", unknown, True)
check_certauth_login(o, "Rejected by the application, allow-authfail",
                     CA + ",allow-authfail", unknown, False,
                     auth_begin_rv = gensio.GE_AUTHREJECT)

del o
test_shutdown()
