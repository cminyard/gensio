#
#  gensio - A library for abstracting stream I/O
#  Copyright (C) 2018  Corey Minyard <minyard@acm.org>
#
#  SPDX-License-Identifier: GPL-2.0-only
#

from utils import *
import gensio

print("Test certauth over ssl over tcp")

print("Bypass auth")
TestAcceptConnect(o,
       ("certauth(),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,ipv4,localhost,0" %
        (keydir, keydir)),
       ("certauth(),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,ipv4,localhost,0" %
        (keydir, keydir)),
       "certauth(),ssl(CA=%s/CA.pem),tcp,localhost," % keydir,
                  do_small_test, auth_begin_rv=0)

print("Normal password")
TestAcceptConnect(o,
       ("certauth(enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,ipv4,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,ipv4,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password,password=asdfasdf),ssl(CA=%s/CA.pem),tcp,localhost," %
        keydir),
                  do_small_test, expect_pw = "asdfasdf", expect_pw_rv = 0)

print("Password request")
TestAcceptConnect(o,
       ("certauth(enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password),ssl(CA=%s/CA.pem),tcp,localhost," %
        keydir),
                  do_small_test, expect_pw = "jkl;", expect_pw_rv = 0,
                  password = "jkl;")

print("Password + 2fa")
TestAcceptConnect(o,
       ("certauth(enable-password,enable-2fa),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password,enable-2fa),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir)),
       ("certauth(enable-password),ssl(CA=%s/CA.pem),tcp,localhost," %
        keydir),
                  do_small_test, expect_pw = "jkl;", expect_pw_rv = 0,
                  password = "jkl;",
                  expect_2fa = "Hello There", expect_2fa_rv = 0,
                  val_2fa = "Hello There")

print("Normal certificate")
TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/clientkey.pem,cert=%s/clientcert.pem),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
                  do_small_test)

print("No user certificate")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir)),
                  do_small_test)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Bad server certificate")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/clientkey.pem,cert=%s/clientcert.pem,servercert=%s/badcert.pem),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir, keydir)),
                  do_small_test)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Bad SSL certificate")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/clientkey.pem,cert=%s/clientcert.pem),ssl(CA=%s/badCA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
                  do_small_test)
except Exception as e:
    if str(e) != "gensio:open_s: Certificate is not valid":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Bad user certificate")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/badclientkey.pem,cert=%s/badclientcert.pem),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
                  do_small_test)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Bad user certificate with good password")
TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem,enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem,enable-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/badclientkey.pem,cert=%s/badclientcert.pem,password=asdfasdf,enable-password),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
           do_small_test, expect_pw = "asdfasdf", expect_pw_rv = 0)

print("Bad user certificate with good password require")
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/badclientkey.pem,cert=%s/badclientcert.pem,password=asdfasdf,enable-password),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
           do_small_test, expect_pw = "asdfasdf", expect_pw_rv = 0)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Good user certificate with no password but required")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/clientkey.pem,cert=%s/clientcert.pem),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
           do_small_test, expect_pw = "asdfasdf", expect_pw_rv = 0)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Good user certificate with bad password required")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem,require-password),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/clientkey.pem,cert=%s/clientcert.pem,enable-password,password=jkl),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
                      do_small_test, expect_pw = "jkl", expect_pw_rv = gensio.GE_CERTINVALID)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Password when disabled")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(enable-password,password=jkl),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir)),
                      do_small_test, expect_pw = "jkl", expect_pw_rv = 0)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

print("Password when disabled with bad certificate")
exc = False
try:
    TestAcceptConnect(o,
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(CA=%s/clientcert.pem),ssl(key=%s/key.pem,cert=%s/cert.pem),tcp,localhost,0" %
        (keydir, keydir, keydir)),
       ("certauth(key=%s/badclientkey.pem,cert=%s/badclientcert.pem,enable-password,password=jkl),ssl(CA=%s/CA.pem),tcp,localhost," %
        (keydir, keydir, keydir)),
                      do_small_test, expect_pw = "jkl", expect_pw_rv = 0)
except Exception as e:
    if str(e) != "gensio:open_s: Authentication tokens rejected":
        raise Exception("Unexpected exception: '%s'" % str(e))
    exc = True
    pass
if not exc:
    raise Exception("Did not get expected exception")
print("  Success!")

del o
test_shutdown()
