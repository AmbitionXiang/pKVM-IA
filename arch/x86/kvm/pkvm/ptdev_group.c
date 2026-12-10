// SPDX-License-Identifier: GPL-2.0

#include <linux/bitmap.h>
#include "debug.h"
#include "pkvm.h"
#include "ptdev_group.h"
#include "ptdev.h"
#include "pkvm_iommu.h"

static struct pkvm_ptdev_group ptdev_groups[PKVM_MAX_BOOT_PTDEV_NUM];
static bool ptdev_groups_ready;

/* Serialize group ownership and setup/teardown before taking member locks. */
static DEFINE_PKVM_SPINLOCK(ptdev_groups_lock);

void pkvm_ptdev_groups_lock(void)
{
	pkvm_spin_lock(&ptdev_groups_lock);
}

void pkvm_ptdev_groups_unlock(void)
{
	pkvm_spin_unlock(&ptdev_groups_lock);
}

/* Validate the entire manifest before publishing any membership. */
static int validate_ptdev_group_manifest(void)
{
	DECLARE_BITMAP(seen_groups, PKVM_MAX_BOOT_PTDEV_NUM) = { 0 };
	unsigned int nr_devs = pkvm_hyp->boot_ptdev_cnt;
	unsigned int nr_groups = pkvm_hyp->boot_ptdev_group_cnt;
	unsigned int i, j;

	if (nr_devs > PKVM_MAX_BOOT_PTDEV_NUM || nr_groups > nr_devs ||
	    (nr_devs && !nr_groups)) {
		pkvm_err("invalid ptdev manifest counts: devices=%u groups=%u\n",
			 nr_devs, nr_groups);
		return -EINVAL;
	}

	for (i = 0; i < nr_devs; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];

		if (entry->group_id >= nr_groups) {
			pkvm_err("invalid ptdev group: bdf=0x%x group=%u\n",
				 entry->bdf, entry->group_id);
			return -EINVAL;
		}
		for (j = 0; j < i; j++) {
			if (pkvm_hyp->boot_ptdev_manifest[j].bdf == entry->bdf) {
				pkvm_err("duplicate ptdev manifest BDF: 0x%x\n",
					 entry->bdf);
				return -EINVAL;
			}
		}
		__set_bit(entry->group_id, seen_groups);
	}

	/* The host builder emits dense IDs, with at least one member per group. */
	i = find_first_zero_bit(seen_groups, nr_groups);
	if (i != nr_groups) {
		pkvm_err("empty ptdev manifest group: %u\n", i);
		return -EINVAL;
	}
	return 0;
}

int pkvm_init_ptdev_groups(void)
{
	unsigned int i;
	int ret;

	/* Never reset group state after it has been published. */
	if (smp_load_acquire(&ptdev_groups_ready))
		return -EBUSY;

	ret = validate_ptdev_group_manifest();
	if (ret)
		return ret;

	for (i = 0; i < pkvm_hyp->boot_ptdev_group_cnt; i++) {
		struct pkvm_ptdev_group *group = &ptdev_groups[i];

		group->id = i;
		group->nr_members = 0;
		group->vm_handle = PKVM_PTDEV_GROUP_VM_UNBOUND;
		group->nr_open_devs = 0;
		INIT_LIST_HEAD(&group->retained_devs);
	}

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];
		struct pkvm_ptdev_group *group = &ptdev_groups[entry->group_id];

		group->nr_members++;
	}

	/* Membership is immutable; lookups need no locks after publication. */
	smp_store_release(&ptdev_groups_ready, true);
	pkvm_info("ptdev groups initialized: groups=%u devices=%u\n",
		  pkvm_hyp->boot_ptdev_group_cnt, pkvm_hyp->boot_ptdev_cnt);
	return 0;
}

struct pkvm_ptdev_group *pkvm_ptdev_group_lookup(u16 bdf)
{
	unsigned int i;

	/* Pairs with publication after all group state has been initialized. */
	if (!smp_load_acquire(&ptdev_groups_ready))
		return NULL;

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];

		if (entry->bdf == bdf)
			return &ptdev_groups[entry->group_id];
	}
	return NULL;
}

/* Check existing members without requiring unused devices to have an entry. */
static int validate_group_acquire(struct pkvm_ptdev_group *group, int vm_handle)
{
	unsigned int i;

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];
		struct pkvm_ptdev *ptdev;
		int ret = 0;

		if (entry->group_id != group->id)
			continue;
		ptdev = pkvm_get_ptdev(entry->bdf);
		if (!ptdev)
			continue;
		pkvm_spin_lock(&ptdev->lock);
		/* No member may be attached before the group is claimed. */
		if (ptdev->vm_handle >= 0)
			ret = -EBUSY;
		else
			ret = pkvm_iommu_check_dev_owner(ptdev, vm_handle);
		pkvm_spin_unlock(&ptdev->lock);
		pkvm_put_ptdev(ptdev);
		if (ret)
			return ret;
	}
	return 0;
}

/* The outer group lock keeps setup associations stable during this walk. */
static int set_group_dma(struct pkvm_ptdev_group *group, bool enabled)
{
	unsigned int i;

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];
		struct pkvm_ptdev *ptdev;
		int ret;

		if (entry->group_id != group->id)
			continue;
		/* An absent ptdev has no configured DMA entry. */
		ptdev = pkvm_get_ptdev(entry->bdf);
		if (!ptdev)
			continue;
		pkvm_spin_lock(&ptdev->lock);
		/* Reuse mode selection, cache invalidation and failure checks. */
		if (enabled) {
			ret = pkvm_iommu_resume_host_dma(ptdev);
		} else {
			ret = pkvm_iommu_pause_dev_dma(ptdev);
			if (!ret && ptdev->dma_domain)
				ptdev->group_dma_paused = true;
		}
		pkvm_spin_unlock(&ptdev->lock);
		pkvm_put_ptdev(ptdev);
		if (ret)
			return ret;
	}
	return 0;
}

int pkvm_ptdev_group_release(struct pkvm_ptdev_group *group)
{
	struct pkvm_ptdev *ptdev, *tmp;
	int ret;

	/* All guest mappings must be withdrawn before restoring any host BAR. */
	/* Keep ownership on failure so teardown can retry the remaining cleanup. */
	group->restoring = true;
	ret = set_group_dma(group, false);
	if (ret)
		return ret;
	list_for_each_entry(ptdev, &group->retained_devs, group_node) {
		pkvm_spin_lock(&ptdev->lock);
		ret = pkvm_restore_ptdev_mmio_ranges_locked(ptdev);
		pkvm_spin_unlock(&ptdev->lock);
		if (ret)
			return ret;
	}
	/* Restore HOST/UNBOUND entries, including members which never attached. */
	ret = set_group_dma(group, true);
	if (ret)
		return ret;
	/* Keep every group reference until all BAR ranges have been returned. */
	list_for_each_entry_safe(ptdev, tmp, &group->retained_devs, group_node) {
		list_del_init(&ptdev->group_node);
		pkvm_put_ptdev(ptdev);
	}
	/* Guest entries stay paused until VFIO tears them down. */
	group->restoring = false;
	group->vm_handle = PKVM_PTDEV_GROUP_VM_UNBOUND;
	return 0;
}

static void report_group_acquire(struct pkvm_ptdev_group *group)
{
	unsigned int i;

	for (i = 0; i < pkvm_hyp->boot_ptdev_cnt; i++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry =
			&pkvm_hyp->boot_ptdev_manifest[i];

		if (entry->group_id == group->id)
			pkvm_info("group %u device %02x:%02x.%x: managed by VM %d; unbind or use vfio for this VM, otherwise host use may fail.\n",
				  group->id, entry->bdf >> 8,
				  (entry->bdf >> 3) & 0x1f, entry->bdf & 7,
				  group->vm_handle);
	}
}

int pkvm_ptdev_group_acquire(struct pkvm_ptdev_group *group, int vm_handle)
{
	int ret, rollback_ret;

	if (!group || vm_handle < 0)
		return -EINVAL;
	if (group->restoring)
		return -EBUSY;
	/* Subsequent cold-boot attaches reuse the first member's protection. */
	if (group->vm_handle >= 0)
		return group->vm_handle == vm_handle ? 0 : -EPERM;

	ret = validate_group_acquire(group, vm_handle);
	if (ret)
		return ret;
	/* Reserve the group before protecting all members, including unused ones. */
	group->vm_handle = vm_handle;
	/* VFIO still needs BAR access; revoke metadata ranges at publication. */
	ret = set_group_dma(group, false);
	if (!ret) {
		report_group_acquire(group);
		return 0;
	}

	rollback_ret = pkvm_ptdev_group_release(group);
	return rollback_ret ? rollback_ret : ret;
}

int pkvm_ptdev_group_check_setup(struct pkvm_ptdev *ptdev, int domain_vm_handle)
{
	struct pkvm_ptdev_group *group = pkvm_ptdev_group_lookup(ptdev->bdf);

	if (!group)
		return -EPERM;
	if (ptdev->vm_handle >= 0 || group->restoring)
		return -EBUSY;
	if (group->vm_handle >= 0 && domain_vm_handle >= 0 &&
	    domain_vm_handle != group->vm_handle)
		return -EPERM;
	/* HOST and UNBOUND entries are allowed, but stay paused in an owned group. */
	/* Entry reuse is checked by the caller; setup does not claim the group. */
	return 0;
}

bool pkvm_ptdev_group_owned(u16 bdf)
{
	struct pkvm_ptdev_group *group = pkvm_ptdev_group_lookup(bdf);

	return group && group->vm_handle >= 0;
}

int pkvm_ptdev_groups_release_vm(int vm_handle)
{
	unsigned int i;
	int ret = 0;

	pkvm_ptdev_groups_lock();
	/* Failed first attach may own a group without a VM-list member. */
	for (i = 0; i < pkvm_hyp->boot_ptdev_group_cnt; i++) {
		struct pkvm_ptdev_group *group = &ptdev_groups[i];

		if (group->vm_handle != vm_handle)
			continue;
		if (group->nr_open_devs) {
			ret = -EBUSY;
			break;
		}
		ret = pkvm_ptdev_group_release(group);
		if (ret)
			break;
	}
	pkvm_ptdev_groups_unlock();
	return ret;
}
