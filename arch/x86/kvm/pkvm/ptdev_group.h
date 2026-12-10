/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __PKVM_X86_PTDEV_GROUP_H
#define __PKVM_X86_PTDEV_GROUP_H

#include <linux/list.h>
#include <linux/types.h>

#define PKVM_PTDEV_GROUP_VM_UNBOUND (-1)

/* Membership is immutable and stored only in the boot manifest. */
struct pkvm_ptdev_group {
	/* Immutable after initialization. IDs are local to the boot manifest. */
	u16 id;
	u16 nr_members;

	/* Protected by the global group management lock. */
	int vm_handle;
	/* Count successful attaches, including devices awaiting BAR publication. */
	u16 nr_open_devs;
	/* Retain attached devices, including detached ones awaiting BAR return. */
	struct list_head retained_devs;
	/* Failed cleanup retains ownership and blocks further attachment. */
	bool restoring;
};

/* Called once during serialized hyp global initialization. */
int pkvm_init_ptdev_groups(void);

/* No reference is acquired: groups live for the hypervisor's lifetime. */
struct pkvm_ptdev_group *pkvm_ptdev_group_lookup(u16 bdf);

struct pkvm_ptdev;

/* Lock before ptdev, VM, domain and IOMMU locks; never acquire in reverse. */
void pkvm_ptdev_groups_lock(void);
void pkvm_ptdev_groups_unlock(void);

/* The following operations require the group management lock. */
/* Acquire/release walk members: do not hold a ptdev, VM or domain lock. */
int pkvm_ptdev_group_acquire(struct pkvm_ptdev_group *group, int vm_handle);
int pkvm_ptdev_group_release(struct pkvm_ptdev_group *group);
/* Caller also holds ptdev->lock and the target domain's lock. */
int pkvm_ptdev_group_check_setup(struct pkvm_ptdev *ptdev, int domain_vm_handle);
bool pkvm_ptdev_group_owned(u16 bdf);

/* Takes the management lock internally, after VM-list teardown. */
int pkvm_ptdev_groups_release_vm(int vm_handle);

#endif /* __PKVM_X86_PTDEV_GROUP_H */
