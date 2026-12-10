// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP-LS attribute encoding test
 * Copyright (C) 2026 Minghan Chan <mhchann082@gmail.com>
 *
 * Checks that a Link State edge from the TED is encoded with the IGP Metric
 * TLV (1095) length of its IGP (RFC 9552 section 5.3.2.4), whatever the
 * metric value.
 *
 * Also checks that two link attributes compare equal, and so share one
 * interned attribute, only when they are the same, and then hash the same.
 */

#include <zebra.h>

#include "privs.h"
#include "stream.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_ls_ted.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

#define TLV_MAX 8

struct test_case {
	const char *name;
	const char *desc;
	enum ls_origin origin;
	uint32_t metric;
	uint8_t tlv[TLV_MAX];
	size_t tlv_len;
};

static const struct test_case tests[] = {
	{
		"OSPFv2-1",
		"OSPFv2 metric 1 is 2 octets",
		OSPFv2,
		1,
		{ 0x04, 0x47, 0x00, 0x02, 0x00, 0x01 },
		6,
	},
	{
		"OSPFv2-100",
		"OSPFv2 metric 100 is 2 octets",
		OSPFv2,
		100,
		{ 0x04, 0x47, 0x00, 0x02, 0x00, 0x64 },
		6,
	},
	{
		"OSPFv2-1000",
		"OSPFv2 metric 1000 is 2 octets",
		OSPFv2,
		1000,
		{ 0x04, 0x47, 0x00, 0x02, 0x03, 0xe8 },
		6,
	},
	{
		"OSPFv2-65535",
		"OSPFv2 metric 65535 is 2 octets",
		OSPFv2,
		65535,
		{ 0x04, 0x47, 0x00, 0x02, 0xff, 0xff },
		6,
	},
	{
		"ISIS-L2-10",
		"IS-IS L2 wide metric 10 is 3 octets",
		ISIS_L2,
		10,
		{ 0x04, 0x47, 0x00, 0x03, 0x00, 0x00, 0x0a },
		7,
	},
	{
		"ISIS-L1-1000",
		"IS-IS L1 wide metric 1000 is 3 octets",
		ISIS_L1,
		1000,
		{ 0x04, 0x47, 0x00, 0x03, 0x00, 0x03, 0xe8 },
		7,
	},
	{
		"ISIS-L2-16777215",
		"IS-IS L2 wide metric 16777215 is 3 octets",
		ISIS_L2,
		16777215,
		{ 0x04, 0x47, 0x00, 0x03, 0xff, 0xff, 0xff },
		7,
	},
};

static void dump(const char *what, const uint8_t *buf, size_t len)
{
	printf("  %s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", buf[i]);
	printf("\n");
}

static void run_test(const struct test_case *t)
{
	struct ls_attributes ls_attr = {};
	struct bgp_ls_attr *attr;
	struct stream *s;
	int len;
	bool ok;

	printf("%s: %s\n", t->name, t->desc);

	ls_attr.adv.origin = t->origin;
	ls_attr.metric = t->metric;
	SET_FLAG(ls_attr.flags, LS_ATTR_METRIC);

	attr = bgp_ls_attr_alloc();
	s = stream_new(64);

	ok = bgp_ls_populate_link_attr(&ls_attr, attr) == 0;
	len = ok ? bgp_ls_encode_attr(s, attr) : -1;
	ok = len == (int)t->tlv_len && memcmp(STREAM_DATA(s), t->tlv, t->tlv_len) == 0;

	if (!ok) {
		dump("expected", t->tlv, t->tlv_len);
		dump("got     ", STREAM_DATA(s), stream_get_endp(s));
		failed++;
	}
	printf("%s\n", ok ? "OK" : "failed");

	stream_free(s);
	bgp_ls_attr_free(attr);
}

static float float_bits(uint32_t bits)
{
	float f;

	memcpy(&f, &bits, sizeof(f));
	return f;
}

#define BW_NEG_ZERO 0x80000000U
#define BW_NAN	    0x7fc00000U

enum cmp_field {
	CMP_DELAY,
	CMP_MAX_LINK_BW,
	CMP_UNRESV_BW,
	CMP_RESIDUAL_BW,
};

struct cmp_case {
	const char *name;
	const char *desc;
	enum cmp_field field;
	uint32_t val1, val2; /* delay, or a bandwidth's IEEE-754 bits */
	bool equal;
};

static const struct cmp_case cmp_tests[] = {
	{ "CMP-DELAY", "links that differ only in delay differ", CMP_DELAY, 1000, 5000, false },
	{ "CMP-DELAY-SAME", "links with the same delay are equal", CMP_DELAY, 1000, 1000, true },
	{ "CMP-MAX-BW-ZERO", "max link bandwidth -0.0 differs from 0.0", CMP_MAX_LINK_BW,
	  BW_NEG_ZERO, 0, false },
	{ "CMP-UNRESV-BW-ZERO", "unreserved bandwidth -0.0 differs from 0.0", CMP_UNRESV_BW,
	  BW_NEG_ZERO, 0, false },
	{ "CMP-RESIDUAL-BW-NAN", "residual bandwidth NaN differs from 1.0", CMP_RESIDUAL_BW,
	  BW_NAN, 0x3f800000U, false },
	{ "CMP-RESIDUAL-BW-NAN-SAME", "residual bandwidth NaN equals the same NaN",
	  CMP_RESIDUAL_BW, BW_NAN, BW_NAN, true },
};

static void cmp_set(struct bgp_ls_attr *attr, enum cmp_field field, uint32_t val)
{
	switch (field) {
	case CMP_DELAY:
		SET_FLAG(attr->present_tlvs, BGP_LS_ATTR_DELAY_BIT);
		attr->delay = val;
		break;
	case CMP_MAX_LINK_BW:
		SET_FLAG(attr->present_tlvs, BGP_LS_ATTR_MAX_LINK_BW_BIT);
		attr->max_link_bw = float_bits(val);
		break;
	case CMP_UNRESV_BW:
		SET_FLAG(attr->present_tlvs, BGP_LS_ATTR_UNRESV_BW_BIT);
		attr->unreserved_bw[BGP_LS_MAX_UNRESV_BW - 1] = float_bits(val);
		break;
	case CMP_RESIDUAL_BW:
		SET_FLAG(attr->present_tlvs, BGP_LS_ATTR_RESIDUAL_BW_BIT);
		attr->residual_bw = float_bits(val);
		break;
	}
}

static void run_cmp_test(const struct cmp_case *t)
{
	struct bgp_ls_attr *attr1 = bgp_ls_attr_alloc();
	struct bgp_ls_attr *attr2 = bgp_ls_attr_alloc();
	bool equal, same_hash, ok;

	printf("%s: %s\n", t->name, t->desc);

	/* Same IGP metric on both, as for the links in GitHub issue #24522 */
	SET_FLAG(attr1->present_tlvs, BGP_LS_ATTR_IGP_METRIC_BIT);
	SET_FLAG(attr2->present_tlvs, BGP_LS_ATTR_IGP_METRIC_BIT);
	attr1->igp_metric = attr2->igp_metric = 10;
	attr1->igp_metric_len = attr2->igp_metric_len = 3;
	cmp_set(attr1, t->field, t->val1);
	cmp_set(attr2, t->field, t->val2);

	equal = bgp_ls_attr_cmp(attr1, attr2) == 0 && bgp_ls_attr_cmp(attr2, attr1) == 0;
	same_hash = bgp_ls_attr_hash_key(attr1) == bgp_ls_attr_hash_key(attr2);
	/* Equal attributes must hash the same, or interning breaks */
	ok = equal == t->equal && (!equal || same_hash);

	if (!ok) {
		printf("  compare %s, want %s; hash %s\n", equal ? "equal" : "different",
		       t->equal ? "equal" : "different", same_hash ? "same" : "different");
		failed++;
	}
	printf("%s\n", ok ? "OK" : "failed");

	bgp_ls_attr_free(attr1);
	bgp_ls_attr_free(attr2);
}

int main(void)
{
	for (size_t i = 0; i < array_size(tests); i++)
		run_test(&tests[i]);
	for (size_t i = 0; i < array_size(cmp_tests); i++)
		run_cmp_test(&cmp_tests[i]);

	printf("failures: %d\n", failed);
	return failed;
}
