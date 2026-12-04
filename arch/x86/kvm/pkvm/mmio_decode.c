// SPDX-License-Identifier: GPL-2.0
#include <linux/array_size.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/string.h>
#include <asm/inat.h>
#include <asm/insn.h>
#include <asm/insn-eval.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include "pci_config.h"
#include "mmio_decode.h"
#include "mmu.h"

int pkvm_decode_mmio(const u8 *bytes, unsigned int size, struct pkvm_mmio_insn *op)
{
	struct insn insn;
	enum insn_mmio_type type;
	insn_byte_t opcode, prefix;
	bool moffs = false;
	int i, width;

	memset(op, 0, sizeof(*op));
	if (insn_decode(&insn, bytes, size, INSN_MODE_64) ||
	    insn.emulate_prefix_size || insn_is_avx_or_xop(&insn) || insn_is_rex2(&insn))
		return -EINVAL;
	for_each_insn_prefix((&insn), i, prefix) {
		insn_attr_t attr = inat_get_opcode_attribute(prefix);

		if (attr == INAT_MAKE_PREFIX(INAT_PFX_REPNE) ||
		    attr == INAT_MAKE_PREFIX(INAT_PFX_REPE) ||
		    attr == INAT_MAKE_PREFIX(INAT_PFX_LOCK))
			return -EOPNOTSUPP;
	}

	opcode = insn.opcode.bytes[0];
	if (opcode >= MOV_AL_MOFFS_OPCODE && opcode <= MOV_MOFFS_ACC_OPCODE) {
		width = opcode & 1 ? insn.opnd_bytes : 1;
		moffs = true;
		op->write = opcode >= MOV_MOFFS_AL_OPCODE;
	} else if (opcode == MOVSXD_OPCODE) {
		if (!X86_REX_W(insn.rex_prefix.value))
			return -EOPNOTSUPP;
		width = 4;
		op->reg_width = insn.opnd_bytes;
		op->sign_extend = true;
	} else {
		type = insn_decode_mmio(&insn, &width);
		switch (type) {
		case INSN_MMIO_WRITE_IMM:
			if (X86_MODRM_REG(insn.modrm.value))
				return -EINVAL;
			op->immediate = true;
			op->value = width == 8 ? sign_extend64(insn.immediate.value, 31) :
						 (u32)insn.immediate.value;
			fallthrough;
		case INSN_MMIO_WRITE:
			op->write = true;
			break;
		case INSN_MMIO_READ_ZERO_EXTEND:
		case INSN_MMIO_READ_SIGN_EXTEND:
			op->reg_width = insn.opnd_bytes;
			op->sign_extend = type == INSN_MMIO_READ_SIGN_EXTEND;
			break;
		case INSN_MMIO_READ:
			break;
		default:
			return -EOPNOTSUPP;
		}
	}
	if (!moffs && (!insn.modrm.nbytes || X86_MODRM_MOD(insn.modrm.value) == 3))
		return -EINVAL;
	if (!pkvm_is_valid_mmio_width(width))
		return -EINVAL;
	op->width = width;
	op->length = insn.length;
	if (!op->reg_width)
		op->reg_width = width;
	if (op->reg_width < width)
		return -EINVAL;
	/* Adapt architectural register numbers to KVM's array, not pt_regs. */
	if (!moffs && !op->immediate) {
		op->reg = X86_MODRM_REG(insn.modrm.value) |
			  (X86_REX_R(insn.rex_prefix.value) ? 8 : 0);
		if (op->reg_width == 1 && !insn.rex_prefix.nbytes && op->reg >= 4) {
			op->reg -= 4;
			op->reg_shift = 8;
		}
	}
	return 0;
}

u64 pkvm_get_mmio_write_value(const struct pkvm_mmio_insn *op, u64 reg)
{
	u64 value = op->immediate ? op->value : reg >> op->reg_shift;

	return value & GENMASK_ULL(op->width * 8 - 1, 0);
}

u64 pkvm_apply_mmio_read_result(const struct pkvm_mmio_insn *op, u64 reg, u64 value)
{
	u64 mask = GENMASK_ULL(op->reg_width * 8 - 1, 0);

	value &= GENMASK_ULL(op->width * 8 - 1, 0);
	if (op->sign_extend)
		value = sign_extend64(value, op->width * 8 - 1);
	value &= mask;
	if (op->reg_width >= 4)
		return value;
	mask <<= op->reg_shift;
	return (reg & ~mask) | (value << op->reg_shift);
}

/* Bounded walk of untrusted Host page tables; never dereference a Host VA. */
static int translate_instruction_va(const struct pkvm_mmio_fetch *f, u64 va, u64 *pa)
{
	u64 table = f->cr3 & f->phys_mask, entry, address, low_mask;
	bool user_page = true;
	int level, ret;

	if ((f->levels != PG_LEVEL_512G && f->levels != PG_LEVEL_256T) ||
	    !__is_canonical_address(va, page_level_shift(f->levels) + PTE_SHIFT) ||
	    (f->cr3 & ~(f->phys_mask | (PAGE_SIZE - 1))))
		return -EINVAL;
	for (level = f->levels; level; level--) {
		ret = pkvm_read_host_ram(table + hyp_mmu_vaddr_to_index(va, level) * sizeof(entry),
					 &entry, sizeof(entry));
		if (ret)
			return ret;
		if (!(entry & _PAGE_PRESENT) || (entry & _PAGE_NX) ||
		    ((entry & GENMASK_ULL(__PHYSICAL_MASK_SHIFT - 1, PAGE_SHIFT)) & ~f->phys_mask))
			return -EACCES;
		user_page &= !!(entry & _PAGE_USER);
		address = entry & f->phys_mask;
		if (level == PG_LEVEL_4K || (entry & _PAGE_PSE)) {
			if (level > PG_LEVEL_1G || (f->user && !user_page) ||
			    (!f->user && f->smep && user_page))
				return -EACCES;
			low_mask = ~page_level_mask(level);
			/* Large-page bit 12 is PAT, not an address bit. */
			if (level > PG_LEVEL_4K) {
				address &= ~_PAGE_PAT_LARGE;
				if (address & low_mask)
					return -EINVAL;
			}
			*pa = address | (va & low_mask);
			return 0;
		}
		table = address;
	}
	return -EINVAL;
}

int pkvm_fetch_mmio_insn(const struct pkvm_mmio_fetch *f, u64 rip,
			 struct pkvm_mmio_insn *op)
{
	u8 bytes[MAX_INSN_SIZE];
	unsigned int done = 0, chunk;
	u64 pa, va;
	int ret;

	while (done < sizeof(bytes)) {
		if (check_add_overflow(rip, (u64)done, &va))
			return -EINVAL;
		ret = translate_instruction_va(f, va, &pa);
		if (ret)
			return ret;
		chunk = min_t(unsigned int, sizeof(bytes) - done,
			      PAGE_SIZE - offset_in_page(pa));
		ret = pkvm_read_host_ram(pa, bytes + done, chunk);
		if (ret)
			return ret;
		done += chunk;
		ret = pkvm_decode_mmio(bytes, done, op);
		if (!ret || ret == -EOPNOTSUPP)
			return ret;
	}
	return -EINVAL;
}
