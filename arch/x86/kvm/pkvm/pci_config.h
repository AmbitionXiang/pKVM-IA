/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __PKVM_PCI_CONFIG_H
#define __PKVM_PCI_CONFIG_H

#include <linux/log2.h>
#include <linux/pci_regs.h>
#include <linux/types.h>

struct pkvm_ptdev;
struct pkvm_mmio_region;
struct kvm_vcpu;

struct pkvm_pci_check_context {
	const void *device;
	u16 field_offset;
	u16 field_size;
	/* Field-relative mask; zero denotes a completely protected range. */
	u32 field_mask;
	u16 access_offset;
	u8 access_width;
	u32 protected_mask;
	u32 new_value;
};

/* Return 0 to allow the write or a negative errno to reject it. */
typedef int (*pkvm_pci_field_check_fn)(
			const struct pkvm_pci_check_context *context);

int pkvm_pci_validate_access(u64 offset, u64 width, bool write, u64 value);
int pkvm_pci_config_check(struct pkvm_ptdev *ptdev, u64 offset, u64 width,
			  bool write, u64 input);

#ifdef CONFIG_PKVM_INTEL
static inline bool pkvm_is_valid_mmio_width(unsigned int width)
{
	return width <= sizeof(u64) && is_power_of_2(width);
}

bool pkvm_overlaps_mmio(u64 start, u64 size);
const struct pkvm_mmio_region *pkvm_find_mmio_region(u64 phys);
int pkvm_access_mmio(const struct pkvm_mmio_region *region, u64 phys,
		     u8 width, bool write, u64 *value);
/* True means the instruction has been completed, including policy denials. */
bool pkvm_handle_host_mmio_exit(struct kvm_vcpu *vcpu,
			       const struct pkvm_mmio_region *region, u64 phys);

int pkvm_pci_config_read(const struct pkvm_ptdev *ptdev, int off, int width, u32 *value);
int pkvm_pci_config_init(void);
int pkvm_pci_host_config(u64 id, u64 offset, u64 width, bool write,
			 u64 input, u64 *output);
#else
static inline bool pkvm_overlaps_mmio(u64 start, u64 size) { return false; }
static inline int pkvm_pci_config_init(void) { return 0; }
#endif

#endif
