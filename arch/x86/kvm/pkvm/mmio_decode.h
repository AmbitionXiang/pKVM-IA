/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __PKVM_MMIO_DECODE_H
#define __PKVM_MMIO_DECODE_H

#include <linux/types.h>

struct pkvm_mmio_insn {
	u8 length;
	u8 width;
	u8 reg;
	u8 reg_width;
	u8 reg_shift;
	bool write;
	bool immediate;
	bool sign_extend;
	u64 value;
};

struct pkvm_mmio_fetch {
	u64 cr3;
	u64 phys_mask;
	u8 levels;
	bool user;
	bool smep;
};

enum {
	MOVSXD_OPCODE = 0x63,
	MOV_AL_MOFFS_OPCODE = 0xa0,
	MOV_MOFFS_AL_OPCODE = 0xa2,
	MOV_MOFFS_ACC_OPCODE = 0xa3,
};

int pkvm_decode_mmio(const u8 *bytes, unsigned int size, struct pkvm_mmio_insn *op);
int pkvm_fetch_mmio_insn(const struct pkvm_mmio_fetch *fetch, u64 rip,
			 struct pkvm_mmio_insn *op);
u64 pkvm_get_mmio_write_value(const struct pkvm_mmio_insn *op, u64 reg);
u64 pkvm_apply_mmio_read_result(const struct pkvm_mmio_insn *op, u64 reg, u64 value);

#endif
