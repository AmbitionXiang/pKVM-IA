// SPDX-License-Identifier: GPL-2.0
#include <linux/kvm_host.h>
#include <linux/overflow.h>
#include <asm/pgtable_types.h>
#include <asm/segment.h>
#include <vmx/vmx.h>
#include <vmx/vmx_ops.h>
#include "pkvm/pci_config.h"
#include "pkvm/mmio_decode.h"
#include "pkvm/debug.h"

bool pkvm_handle_host_mmio_exit(struct kvm_vcpu *vcpu,
			       const struct pkvm_mmio_region *region, u64 phys)
{
	const u64 gva_mask = EPT_VIOLATION_GVA_IS_VALID | EPT_VIOLATION_GVA_TRANSLATED;
	u64 qual = vmx_get_exit_qual(vcpu), cr4 = vmcs_readl(GUEST_CR4);
	u64 access = qual & (EPT_VIOLATION_ACC_READ | EPT_VIOLATION_ACC_WRITE |
			     EPT_VIOLATION_ACC_INSTR);
	u64 rip = vmcs_readl(GUEST_RIP), reg, value;
	struct pkvm_mmio_fetch fetch = {
		.cr3 = vmcs_readl(GUEST_CR3),
		.phys_mask = GENMASK_ULL(boot_cpu_data.x86_phys_bits - 1, PAGE_SHIFT),
		.levels = cr4 & X86_CR4_LA57 ? PG_LEVEL_256T : PG_LEVEL_512G,
		.user = (vmcs_read16(GUEST_CS_SELECTOR) & SEGMENT_RPL_MASK) == USER_RPL,
		.smep = !!(cr4 & X86_CR4_SMEP),
	};
	struct pkvm_mmio_insn op;
	bool write = !!(qual & EPT_VIOLATION_ACC_WRITE);
	int ret;

	/* Page walks, instruction fetches and RMW operations are not scalar MMIO. */
	if ((qual & gva_mask) != gva_mask ||
	    (access != EPT_VIOLATION_ACC_READ && access != EPT_VIOLATION_ACC_WRITE) ||
	    !(vmcs_read32(GUEST_CS_AR_BYTES) & VMX_AR_L_MASK) ||
	    !(vmcs_readl(GUEST_CR0) & X86_CR0_PG))
		return false;
	ret = pkvm_fetch_mmio_insn(&fetch, rip, &op);
	if (ret || op.write != write ||
	    range_overflows_t(u64, offset_in_page(phys), op.width, PAGE_SIZE) ||
	    offset_in_page(vmcs_readl(GUEST_LINEAR_ADDRESS)) != offset_in_page(phys)) {
		pkvm_err_ratelimited("MMIO decode rejected: rip=0x%llx pa=0x%llx region=ECAM err=%d\n",
				     rip, phys, ret);
		return false;
	}
	/* Architectural register encodings match VCPU_REGS_RAX through R15. */
	reg = op.reg == VCPU_REGS_RSP ? vmcs_readl(GUEST_RSP) : vcpu->arch.regs[op.reg];
	value = write ? pkvm_get_mmio_write_value(&op, reg) : 0;
	ret = pkvm_access_mmio(region, phys, op.width, write, &value);
	if (ret) {
		pkvm_err_ratelimited("MMIO blocked: rip=0x%llx pa=0x%llx region=ECAM off=0x%llx op=%s size=%u err=%d\n",
				     rip, phys, phys - region->base,
				     write ? "WRITE" : "READ", op.width, ret);
		value = ~0ULL;
	}
	if (!write) {
		reg = pkvm_apply_mmio_read_result(&op, reg, value);
		if (op.reg == VCPU_REGS_RSP)
			vmcs_writel(GUEST_RSP, reg);
		else
			vcpu->arch.regs[op.reg] = reg;
	}
	vmcs_writel(GUEST_RIP, rip + op.length);
	vmx_set_interrupt_shadow(vcpu, 0);
	return true;
}
