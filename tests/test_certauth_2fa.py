#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

# With 2-factor authentication both parts have to be right, one can't
# make up for the other.

print("Test certauth with 2-factor authentication")
cert = "cert=%s/clientcert.pem,key=%s/clientkey.pem" % (keydir, keydir)

def check_password(name, pw_rv, val_2fa_rv, allowed):
    check_certauth_login(o, name, "enable-password,enable-2fa",
                         "enable-password,password=pw,2fa=1234", allowed,
                         expect_pw = "pw", expect_pw_rv = pw_rv,
                         expect_2fa = "1234", expect_2fa_rv = val_2fa_rv)

def check_cert(name, val_2fa_rv, allowed):
    check_certauth_login(o, name,
                         "CA=%s/clientcert.pem,enable-2fa" % keydir,
                         cert + ",2fa=1234", allowed,
                         expect_2fa = "1234", expect_2fa_rv = val_2fa_rv)

check_password("Right password, right 2fa", 0, 0, True)
check_password("Wrong password, right 2fa", gensio.GE_CERTINVALID, 0, False)
check_password("Unhandled password, right 2fa", gensio.GE_NOTSUP, 0, False)
check_password("Right password, wrong 2fa", 0, gensio.GE_CERTINVALID, False)
check_password("Right password, unhandled 2fa", 0, gensio.GE_NOTSUP, False)
check_cert("Valid certificate, right 2fa", 0, True)
check_cert("Valid certificate, wrong 2fa", gensio.GE_CERTINVALID, False)

del o
test_shutdown()
