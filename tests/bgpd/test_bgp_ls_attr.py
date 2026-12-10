# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsAttr(frrtest.TestMultiOut):
    program = "./test_bgp_ls_attr"


TestBgpLsAttr.okfail("OSPFv2-1: OSPFv2 metric 1 is 2 octets")
TestBgpLsAttr.okfail("OSPFv2-100: OSPFv2 metric 100 is 2 octets")
TestBgpLsAttr.okfail("OSPFv2-1000: OSPFv2 metric 1000 is 2 octets")
TestBgpLsAttr.okfail("OSPFv2-65535: OSPFv2 metric 65535 is 2 octets")
TestBgpLsAttr.okfail("ISIS-L2-10: IS-IS L2 wide metric 10 is 3 octets")
TestBgpLsAttr.okfail("ISIS-L1-1000: IS-IS L1 wide metric 1000 is 3 octets")
TestBgpLsAttr.okfail("ISIS-L2-16777215: IS-IS L2 wide metric 16777215 is 3 octets")
TestBgpLsAttr.okfail("CMP-DELAY: links that differ only in delay differ")
TestBgpLsAttr.okfail("CMP-DELAY-SAME: links with the same delay are equal")
TestBgpLsAttr.okfail("CMP-MAX-BW-ZERO: max link bandwidth -0.0 differs from 0.0")
TestBgpLsAttr.okfail("CMP-UNRESV-BW-ZERO: unreserved bandwidth -0.0 differs from 0.0")
TestBgpLsAttr.okfail("CMP-RESIDUAL-BW-NAN: residual bandwidth NaN differs from 1.0")
TestBgpLsAttr.okfail("CMP-RESIDUAL-BW-NAN-SAME: residual bandwidth NaN equals the same NaN")
