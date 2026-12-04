// SPDX-License-Identifier: GPL-2.0

#include <linux/bitmap.h>
#include "debug.h"
#include "pkvm.h"
#include "ptdev_group.h"

static struct pkvm_ptdev_group ptdev_groups[PKVM_MAX_BOOT_PTDEV_NUM];
static bool ptdev_groups_ready;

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
		group->host_bars_revoked = false;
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
