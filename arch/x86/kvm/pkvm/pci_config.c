// SPDX-License-Identifier: GPL-2.0
#include <linux/align.h>
#include <linux/array_size.h>
#include <linux/bitfield.h>
#include <linux/bitmap.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/limits.h>
#include <linux/log2.h>
#include <linux/overflow.h>
#include <linux/pci-ecam.h>
#include <linux/range.h>
#include <asm/pci_x86.h>
#include "pci_config.h"
#include "mmu.h"
#include "ptdev.h"
#include "memory.h"
#include "debug.h"

enum pkvm_pci_rule_scope {
	PKVM_PCI_HEADER,
	PKVM_PCI_CAP,
	PKVM_PCI_EXT_CAP,
};

enum pkvm_pci_rule_condition {
	PKVM_PCI_ALWAYS,
	PKVM_PCI_TYPE0,
	PKVM_PCI_TYPE1,
	PKVM_PCI_EXP_DEVICE,
	PKVM_PCI_EXP_DEVICE_V2,
};

#define PKVM_PCI_ANY_CAP U16_MAX

struct pkvm_pci_checklist_rule {
	enum pkvm_pci_rule_scope scope;
	u16 cap_id;
	u16 offset; /* Relative to the configuration header or capability. */
	u8 width;
	/*
	 * A zero mask selects the whole field. A write covering any selected
	 * bit invokes check_fn. The default callback rejects the entire write,
	 * even when the selected bits retain their current values.
	 */
	u32 mask;
	enum pkvm_pci_rule_condition condition;
	pkvm_pci_field_check_fn check_fn;
};

static int check_write_denied(const struct pkvm_pci_check_context *context)
{
	(void)context;
	return -EPERM;
}

#define CHECK_FIELD(_scope, _cap, _offset, _width, _mask, _condition, _check_fn) \
	{ .scope = (_scope), .cap_id = (_cap), .offset = (_offset), \
	  .width = (_width), .mask = (_mask), .condition = (_condition), \
	  .check_fn = (_check_fn) }

#define CHECK_FIELD_DEFAULT(_scope, _cap, _offset, _width, _mask, _condition) \
	CHECK_FIELD(_scope, _cap, _offset, _width, _mask, _condition, \
		    check_write_denied)

#define CHECK_HEADER_FIELD(_offset, _width, _mask, _condition) \
	CHECK_FIELD_DEFAULT(PKVM_PCI_HEADER, 0, _offset, _width, _mask, _condition)

static const struct pkvm_pci_checklist_rule pci_checklist[] = {
	CHECK_HEADER_FIELD(PCI_HEADER_TYPE, 1, U8_MAX, PKVM_PCI_ALWAYS),
	CHECK_HEADER_FIELD(PCI_CAPABILITY_LIST, 1, U8_MAX, PKVM_PCI_ALWAYS),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_0, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_1, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_2, 4, U32_MAX, PKVM_PCI_TYPE0),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_3, 4, U32_MAX, PKVM_PCI_TYPE0),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_4, 4, U32_MAX, PKVM_PCI_TYPE0),
	CHECK_HEADER_FIELD(PCI_BASE_ADDRESS_5, 4, U32_MAX, PKVM_PCI_TYPE0),
	CHECK_HEADER_FIELD(PCI_ROM_ADDRESS, 4, U32_MAX, PKVM_PCI_TYPE0),
	CHECK_HEADER_FIELD(PCI_PRIMARY_BUS, 1, U8_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_SECONDARY_BUS, 1, U8_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_SUBORDINATE_BUS, 1, U8_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_IO_BASE, 1, U8_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_IO_LIMIT, 1, U8_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_MEMORY_BASE, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_MEMORY_LIMIT, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_PREF_MEMORY_BASE, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_PREF_MEMORY_LIMIT, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_PREF_BASE_UPPER32, 4, U32_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_PREF_LIMIT_UPPER32, 4, U32_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_IO_BASE_UPPER16, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_IO_LIMIT_UPPER16, 2, U16_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_ROM_ADDRESS1, 4, U32_MAX, PKVM_PCI_TYPE1),
	CHECK_HEADER_FIELD(PCI_BRIDGE_CONTROL, 2,
			   PCI_BRIDGE_CTL_ISA | PCI_BRIDGE_CTL_VGA | 0x10, PKVM_PCI_TYPE1),
	CHECK_FIELD_DEFAULT(PKVM_PCI_CAP, PKVM_PCI_ANY_CAP, PCI_CAP_LIST_ID,
			    2, U16_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PKVM_PCI_ANY_CAP, 0, 4,
			    U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_CAP, PCI_CAP_ID_EXP, PCI_EXP_FLAGS, 2,
			    U16_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_CAP, PCI_CAP_ID_EXP, PCI_EXP_DEVCTL, 2,
			    PCI_EXP_DEVCTL_PHANTOM, PKVM_PCI_EXP_DEVICE),
	CHECK_FIELD_DEFAULT(PKVM_PCI_CAP, PCI_CAP_ID_EXP, PCI_EXP_DEVCTL2, 2,
			    PCI_EXP_DEVCTL2_ARI, PKVM_PCI_EXP_DEVICE_V2),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_ATS, PCI_ATS_CTRL,
			    2, PCI_ATS_CTRL_ENABLE | PCI_ATS_CTRL_STU(U16_MAX),
			    PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_PASID,
			    PCI_PASID_CTRL, 2,
			    PCI_PASID_CTRL_ENABLE | PCI_PASID_CTRL_EXEC |
			    PCI_PASID_CTRL_PRIV, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_PRI, PCI_PRI_CTRL,
			    2, PCI_PRI_CTRL_ENABLE, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_ARI, PCI_ARI_CTRL,
			    2, PCI_ARI_CTRL_MFVC | PCI_ARI_CTRL_ACS | GENMASK(6, 4),
			    PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_ACS, PCI_ACS_CTRL,
			    2, PCI_ACS_SV | PCI_ACS_TB | PCI_ACS_RR | PCI_ACS_CR |
			    PCI_ACS_UF | PCI_ACS_EC | PCI_ACS_DT, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_CTRL, 2,
			    PCI_SRIOV_CTRL_VFE | PCI_SRIOV_CTRL_VFM |
			    PCI_SRIOV_CTRL_MSE | PCI_SRIOV_CTRL_ARI,
			    PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_NUM_VF, 2, U16_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_SYS_PGSIZE, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR + 4, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR + 8, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR + 12, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR + 16, 4, U32_MAX, PKVM_PCI_ALWAYS),
	CHECK_FIELD_DEFAULT(PKVM_PCI_EXT_CAP, PCI_EXT_CAP_ID_SRIOV,
			    PCI_SRIOV_BAR + 20, 4, U32_MAX, PKVM_PCI_ALWAYS),
};

int pkvm_pci_validate_access(u64 off, u64 width, bool write, u64 value)
{
	if (width > sizeof(u32) || !is_power_of_2(width) ||
	    !IS_ALIGNED(off, width) ||
	    range_overflows_t(u64, off, width, PCI_CFG_SPACE_EXP_SIZE))
		return -EINVAL;
	if (value > U32_MAX || (write && value > GENMASK(width * 8 - 1, 0)))
		return -EINVAL;
	return 0;
}

static bool rule_condition_matches(const struct pkvm_pci_checklist_rule *rule,
			 u8 type, u16 flags)
{
	switch (rule->condition) {
	case PKVM_PCI_TYPE0:
		return type == PCI_HEADER_TYPE_NORMAL;
	case PKVM_PCI_TYPE1:
		return type == PCI_HEADER_TYPE_BRIDGE;
	case PKVM_PCI_EXP_DEVICE_V2:
		return FIELD_GET(PCI_EXP_FLAGS_VERS, flags) >= 2 &&
		       FIELD_GET(PCI_EXP_FLAGS_TYPE, flags) != PCI_EXP_TYPE_RC_EC;
	case PKVM_PCI_EXP_DEVICE:
		return FIELD_GET(PCI_EXP_FLAGS_TYPE, flags) != PCI_EXP_TYPE_RC_EC;
	case PKVM_PCI_ALWAYS:
		return true;
	}
	return false;
}

static u32 protected_mask_for_access(const struct pkvm_pci_check_context *context)
{
	u32 mask = 0;
	unsigned int i;

	for (i = 0; i < context->access_width; i++) {
		unsigned int pos = context->access_offset + i;
		u8 byte_mask;

		if (pos < context->field_offset ||
		    pos >= context->field_offset + context->field_size)
			continue;
		byte_mask = context->field_mask ?
			context->field_mask >> ((pos - context->field_offset) * 8) : U8_MAX;
		mask |= (u32)byte_mask << (i * 8);
	}
	return mask;
}

static int check_fields_from_checklist(struct pkvm_pci_check_context *context,
			 enum pkvm_pci_rule_scope scope, unsigned int id,
			 u8 type, u16 flags, unsigned int base, unsigned int end)
{
	unsigned int i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(pci_checklist); i++) {
		const struct pkvm_pci_checklist_rule *rule = &pci_checklist[i];
		unsigned int off = base + rule->offset;

		if (rule->scope != scope ||
		    (rule->cap_id != PKVM_PCI_ANY_CAP && rule->cap_id != id) ||
		    !rule_condition_matches(rule, type, flags))
			continue;
		if (range_overflows_t(unsigned int, off, rule->width, end))
			return -EINVAL;
		context->field_offset = off;
		context->field_size = rule->width;
		context->field_mask = rule->mask;
		context->protected_mask = protected_mask_for_access(context);
		if (!context->protected_mask)
			continue;
		ret = rule->check_fn(context);
		if (ret)
			return ret < 0 ? ret : -EINVAL;
	}
	return 0;
}

static int collect_capability_headers(struct pkvm_ptdev *ptdev)
{
	unsigned long *cap_headers = ptdev->cap_headers;
	unsigned int off;
	u32 header, value;
	int ret;

	ptdev->ext_cfg_aliased = false;
	ret = pkvm_pci_config_read(ptdev, PCI_STATUS, sizeof(u16), &header);
	if (ret)
		return ret;
	if (header & PCI_STATUS_CAP_LIST) {
		ret = pkvm_pci_config_read(ptdev, PCI_CAPABILITY_LIST, sizeof(u8), &value);
		if (ret)
			return ret;
		for (off = value; off; off = FIELD_GET(PCI_CAP_LIST_NEXT_MASK, header)) {
			if (off < PCI_STD_HEADER_SIZEOF || off >= PCI_CFG_SPACE_SIZE ||
			    !IS_ALIGNED(off, sizeof(u32)) ||
			    __test_and_set_bit(off / sizeof(u32), cap_headers))
				return -EINVAL;
			ret = pkvm_pci_config_read(ptdev, off, sizeof(u16), &header);
			if (ret)
				return ret;
		}
	}

	ret = pkvm_pci_config_read(ptdev, PCI_CFG_SPACE_SIZE, sizeof(header), &header);
	if (ret)
		return ret;
	if (!header || header == U32_MAX)
		return 0;

	/* Some bridges alias the first 256 bytes of config space throughout ECAM. */
	ret = pkvm_pci_config_read(ptdev, PCI_VENDOR_ID, sizeof(value), &value);
	if (ret)
		return ret;
	if (header == value) {
		for (off = 2 * PCI_CFG_SPACE_SIZE; off < PCI_CFG_SPACE_EXP_SIZE;
		     off += PCI_CFG_SPACE_SIZE) {
			ret = pkvm_pci_config_read(ptdev, off, sizeof(value), &value);
			if (ret)
				return ret;
			if (header != value)
				break;
		}
		if (off == PCI_CFG_SPACE_EXP_SIZE) {
			ptdev->ext_cfg_aliased = true;
			return 0;
		}
	}

	off = PCI_CFG_SPACE_SIZE;
	for (;;) {
		if (!header || header == U32_MAX || (header >> 20) != PCI_EXT_CAP_NEXT(header))
			return -EINVAL;
		__set_bit(off / sizeof(u32), cap_headers);

		off = PCI_EXT_CAP_NEXT(header);
		if (!off)
			break;
		if (off < PCI_CFG_SPACE_SIZE ||
		    range_overflows_t(unsigned int, off, sizeof(header), PCI_CFG_SPACE_EXP_SIZE) ||
		    test_bit(off / sizeof(u32), cap_headers))
			return -EINVAL;
		ret = pkvm_pci_config_read(ptdev, off, sizeof(header), &header);
		if (ret)
			return ret;
	}
	return 0;
}

/* Caller holds the device lock through the checks and physical write. */
int pkvm_pci_config_check(struct pkvm_ptdev *ptdev, u64 off, u64 width,
			  bool write, u64 input)
{
	struct pkvm_pci_check_context context;
	unsigned long bit, nbits;
	unsigned int base, end;
	u32 header;
	u8 type;
	int ret;

	ret = pkvm_pci_validate_access(off, width, write, input);
	if (ret || !write)
		return ret;
	context = (struct pkvm_pci_check_context) {
		.device = ptdev,
		.access_offset = off,
		.access_width = width,
		.new_value = input,
	};
	if (!ptdev->pci_header_type_valid) {
		ret = pkvm_pci_config_read(ptdev, PCI_HEADER_TYPE, sizeof(u8), &header);
		if (ret)
			return ret;
		header &= PCI_HEADER_TYPE_MASK;
		if (header != PCI_HEADER_TYPE_NORMAL && header != PCI_HEADER_TYPE_BRIDGE)
			return -EOPNOTSUPP;
		ptdev->pci_header_type = header;
		ptdev->pci_header_type_valid = true;
	}
	type = ptdev->pci_header_type;
	if (off < PCI_STD_HEADER_SIZEOF)
		return check_fields_from_checklist(&context, PKVM_PCI_HEADER, 0,
						  type, 0, 0, PCI_STD_HEADER_SIZEOF);

	// lazy load capability headers
	if (!ptdev->cap_headers_valid) {
		bitmap_zero(ptdev->cap_headers, PCI_CFG_SPACE_EXP_SIZE / sizeof(u32));
		ret = collect_capability_headers(ptdev);
		if (ret)
			return ret;
		ptdev->cap_headers_valid = true;
	}
	if (ptdev->ext_cfg_aliased && off >= PCI_CFG_SPACE_SIZE)
		return -EPERM;

	/* Find the closest capability start at or below the access offset. */
	nbits = off / sizeof(u32) + 1;
	bit = find_last_bit(ptdev->cap_headers, nbits);
	if (bit == nbits)
		return 0;
	base = bit * sizeof(u32);
	if (off >= PCI_CFG_SPACE_SIZE && base < PCI_CFG_SPACE_SIZE)
		return 0;

	end = base < PCI_CFG_SPACE_SIZE ? PCI_CFG_SPACE_SIZE : PCI_CFG_SPACE_EXP_SIZE;
	end = find_next_bit(ptdev->cap_headers, end / sizeof(u32), bit + 1) * sizeof(u32);
	ret = pkvm_pci_config_read(ptdev, base, sizeof(header), &header);
	if (ret)
		return ret;
	if (base < PCI_CFG_SPACE_SIZE)
		return check_fields_from_checklist(&context, PKVM_PCI_CAP,
				header & PCI_CAP_ID_MASK, type, header >> 16, base, end);
	return check_fields_from_checklist(&context, PKVM_PCI_EXT_CAP,
					  PCI_EXT_CAP_ID(header), type, 0, base, end);
}

enum pkvm_pci_config_state {
	PKVM_PCI_CONFIG_UNINITIALIZED,
	PKVM_PCI_CONFIG_INITIALIZING,
	PKVM_PCI_CONFIG_READY,
	PKVM_PCI_CONFIG_FAILED,
};

static enum pkvm_pci_config_state config_state;

static const struct pkvm_mmio_region *find_overlapping_mmio_region(const struct range *request)
{
	unsigned int i;

	for (i = 0; i < pkvm_hyp->ecam_count; i++) {
		const struct pkvm_mmio_region *r = &pkvm_hyp->ecam[i];
		struct range window = DEFINE_RANGE(r->base, r->base + r->size - 1);

		if (range_overlaps(request, &window))
			return r;
	}
	return NULL;
}

bool pkvm_overlaps_mmio(u64 start, u64 size)
{
	struct range request;
	u64 end;

	if (!size || check_add_overflow(start, size, &end))
		return true;
	request = DEFINE_RANGE(start, end - 1);
	return find_overlapping_mmio_region(&request) != NULL;
}

static bool mmio_regions_overlap(const struct pkvm_mmio_region *a,
				 const struct pkvm_mmio_region *b)
{
	return a->base < b->base + b->size && b->base < a->base + a->size;
}

const struct pkvm_mmio_region *pkvm_find_mmio_region(u64 phys)
{
	struct range request = DEFINE_RANGE(phys, phys);

	return find_overlapping_mmio_region(&request);
}

int pkvm_access_mmio(const struct pkvm_mmio_region *region, u64 phys,
		     u8 width, bool write, u64 *value)
{
	u64 offset;
	u16 bdf;

	if (READ_ONCE(config_state) != PKVM_PCI_CONFIG_READY)
		return -EAGAIN;
	if (!region || !value || !pkvm_is_valid_mmio_width(width))
		return -EINVAL;
	if (phys < region->base || !IS_ALIGNED(phys, width))
		return -EINVAL;
	offset = phys - region->base;
	if (range_overflows_t(u64, offset, width, region->size))
		return -EINVAL;
	bdf = PCI_DEVID(region->start_bus + (offset >> PCIE_ECAM_BUS_SHIFT),
			 (offset >> PCIE_ECAM_DEVFN_SHIFT) & PCIE_ECAM_DEVFN_MASK);
	return pkvm_pci_host_config(bdf, PCIE_ECAM_REG(offset), width,
				    write, *value, value);
}

static int protect_ecam_windows(void)
{
	unsigned int i;
	int ret;

	/* Finish all hyp mappings before revoking the first Host mapping. */
	for (i = 0; i < pkvm_hyp->ecam_count; i++) {
		const struct pkvm_mmio_region *r = &pkvm_hyp->ecam[i];

		ret = pkvm_hyp_mmu_map((unsigned long)__pkvm_va(r->base), r->base,
				       r->size, pgprot_val(PAGE_KERNEL_IO_NOCACHE));
		if (ret)
			return ret;
	}
	for (i = 0; i < pkvm_hyp->ecam_count; i++) {
		const struct pkvm_mmio_region *r = &pkvm_hyp->ecam[i];

		ret = pkvm_host_donate_hyp_mmio(r->base, r->size);
		if (ret)
			return ret;
	}
	return 0;
}

static void __iomem *pkvm_pci_config_base(u16 bdf)
{
	unsigned int i, bus = PCI_BUS_NUM(bdf);

	for (i = 0; i < pkvm_hyp->ecam_count; i++) {
		const struct pkvm_mmio_region *region = &pkvm_hyp->ecam[i];
		u64 offset;

		if (bus < region->start_bus || bus > region->end_bus)
			continue;
		offset = PCIE_ECAM_OFFSET(bus - region->start_bus,
					  bdf & PCIE_ECAM_DEVFN_MASK, 0);
		return (void __iomem *)__pkvm_va(region->base + offset);
	}
	return NULL;
}

int pkvm_pci_config_read(const struct pkvm_ptdev *ptdev, int off, int width, u32 *value)
{
	void __iomem *addr;
	int ret;

	*value = U32_MAX;
	ret = pkvm_pci_validate_access(off, width, false, 0);
	if (ret)
		return ret;
	addr = pkvm_pci_config_base(ptdev->bdf);
	if (!addr)
		return -EINVAL;
	addr += off;

	switch (width) {
	case 1:
		*value = mmio_config_readb(addr);
		break;
	case 2:
		*value = mmio_config_readw(addr);
		break;
	case 4:
		*value = mmio_config_readl(addr);
		break;
	}
	return 0;
}

static int write_ptdev_config(const struct pkvm_ptdev *ptdev, int off, int width,
			      u32 value)
{
	void __iomem *addr;
	int ret;

	ret = pkvm_pci_validate_access(off, width, true, value);
	if (ret)
		return ret;
	addr = pkvm_pci_config_base(ptdev->bdf);
	if (!addr)
		return -EINVAL;
	addr += off;

	switch (width) {
	case 1:
		mmio_config_writeb(addr, value);
		break;
	case 2:
		mmio_config_writew(addr, value);
		break;
	case 4:
		mmio_config_writel(addr, value);
		break;
	}
	return 0;
}

static int validate_ecam_windows(void)
{
	unsigned int i, j;

	if (!pkvm_hyp->ecam_count ||
	    pkvm_hyp->ecam_count > ARRAY_SIZE(pkvm_hyp->ecam))
		return -ENODEV;
	for (i = 0; i < pkvm_hyp->ecam_count; i++) {
		const struct pkvm_mmio_region *region = &pkvm_hyp->ecam[i];
		unsigned int bus_count;
		u64 end;

		if (region->start_bus > region->end_bus)
			return -EINVAL;
		bus_count = region->end_bus - region->start_bus + 1;
		if (!IS_ALIGNED(region->base, SZ_1M) ||
		    region->size != ((u64)bus_count << PCIE_ECAM_BUS_SHIFT) ||
		    check_add_overflow(region->base, region->size, &end) ||
		    !is_mmio_range(region->base, region->size))
			return -EINVAL;
		for (j = 0; j < i; j++) {
			const struct pkvm_mmio_region *other = &pkvm_hyp->ecam[j];

			if (region->start_bus <= other->end_bus &&
			    other->start_bus <= region->end_bus)
				return -EINVAL;
			if (mmio_regions_overlap(region, other))
				return -EEXIST;
		}
	}
	return 0;
}

static int validate_boot_device_ecam(void)
{
	unsigned int i;

	if (pkvm_hyp->boot_ptdev_cnt > ARRAY_SIZE(pkvm_hyp->boot_ptdev_manifest))
		return -EINVAL;
	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *boot =
			&pkvm_hyp->boot_ptdev_manifest[i];

		if (!pkvm_pci_config_base(boot->bdf))
			return -ENODEV;
	}
	return 0;
}

int pkvm_pci_config_init(void)
{
	unsigned int i;
	int ret;

	if (config_state != PKVM_PCI_CONFIG_UNINITIALIZED)
		return -EPERM;
	WRITE_ONCE(config_state, PKVM_PCI_CONFIG_INITIALIZING);

	/* Validate the complete manifest before changing any MMIO mappings. */
	ret = validate_ecam_windows();
	if (ret)
		goto failed;
	ret = validate_boot_device_ecam();
	if (ret)
		goto failed;
	ret = protect_ecam_windows();
	if (ret)
		goto failed;

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *boot =
			&pkvm_hyp->boot_ptdev_manifest[i];
		struct pkvm_ptdev *ptdev;

		ret = pkvm_get_or_create_ptdev(boot->bdf, &ptdev);
		if (ret)
			goto failed;
		/* Retain this initialization reference until reboot. */
	}
	WRITE_ONCE(config_state, PKVM_PCI_CONFIG_READY);
	pkvm_info("PCI ECAM ready: ecam_count=%u devices_count=%u\n",
		  pkvm_hyp->ecam_count, pkvm_hyp->boot_ptdev_cnt);
	return 0;

failed:
	WRITE_ONCE(config_state, PKVM_PCI_CONFIG_FAILED);
	return ret;
}

static int access_ptdev_config_locked(struct pkvm_ptdev *ptdev,
				u64 off, u64 width, bool write, u64 input, u64 *output)
{
	u32 value;
	int ret;

	/* Host and VFIO use the same checklist in every assignment state. */
	ret = pkvm_pci_config_check(ptdev, off, width, write, input);
	if (ret)
		return ret;

	if (write)
		return write_ptdev_config(ptdev, off, width, input);

	ret = pkvm_pci_config_read(ptdev, off, width, &value);
	if (!ret)
		*output = value;
	return ret;
}

int pkvm_pci_host_config(u64 id, u64 off, u64 width, bool write, u64 input, u64 *output)
{
	struct pkvm_ptdev *ptdev;
	int ret;

	if (READ_ONCE(config_state) != PKVM_PCI_CONFIG_READY)
		return -EAGAIN;
	if (id > U16_MAX)
		return -EINVAL; /* Only physical segment zero is supported. */
	ptdev = pkvm_get_ptdev(id);
	if (!ptdev) {
		ret = pkvm_pci_validate_access(off, width, write, input);
		if (ret)
			return ret;
		if (write)
			return -ENODEV;
		*output = GENMASK(width * 8 - 1, 0);
		return 0;
	}
	pkvm_spin_lock(&ptdev->lock);
	ret = access_ptdev_config_locked(ptdev, off, width, write, input, output);
	pkvm_spin_unlock(&ptdev->lock);
	pkvm_put_ptdev(ptdev);
	return ret;
}
