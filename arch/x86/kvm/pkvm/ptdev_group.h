/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __PKVM_X86_PTDEV_GROUP_H
#define __PKVM_X86_PTDEV_GROUP_H

#include <linux/types.h>

#define PKVM_PTDEV_GROUP_VM_UNBOUND (-1)

/* Membership is immutable and stored only in the boot manifest. */
struct pkvm_ptdev_group {
	/* Immutable after initialization. IDs are local to the boot manifest. */
	u16 id;
	u16 nr_members;

	/* Reserved for group ownership; not yet updated by attach/detach. */
	int vm_handle;
	/* Includes devices being attached once group ownership is wired up. */
	u16 nr_open_devs;
	bool host_bars_revoked;
};

/* Called once during serialized hyp global initialization. */
int pkvm_init_ptdev_groups(void);

/* No reference is acquired: groups live for the hypervisor's lifetime. */
struct pkvm_ptdev_group *pkvm_ptdev_group_lookup(u16 bdf);

#endif /* __PKVM_X86_PTDEV_GROUP_H */
