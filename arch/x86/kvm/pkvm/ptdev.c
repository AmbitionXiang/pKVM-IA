// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2022 Intel Corporation. */

#include <linux/hashtable.h>
#include <linux/pci_regs.h>
#include <linux/range.h>
#include <asm/pkvm_spinlock.h>
#include "pkvm.h"
#include "ptdev.h"
#include "ptdev_group.h"
#include "debug.h"
#include "memory.h"
#include "mmu.h"
#include "pkvm_iommu.h"
#include "vmx/ept.h"

#define MAX_PTDEV_NUM	PKVM_MAX_BOOT_PTDEV_NUM
static DEFINE_HASHTABLE(ptdev_hasht, 8);
static DECLARE_BITMAP(ptdevs_bitmap, MAX_PTDEV_NUM);
static struct pkvm_ptdev pkvm_ptdev[MAX_PTDEV_NUM];
static pkvm_spinlock_t ptdev_lock = __PKVM_SPINLOCK_UNLOCKED;

static bool pkvm_ptdev_mmio_metadata_equal(
	const struct kvm_ptdev_mmio_metadata *left,
	const struct kvm_ptdev_mmio_metadata *right)
{
	if (left->segment != right->segment || left->bdf != right->bdf ||
	    left->nr_ranges != right->nr_ranges ||
	    left->generation != right->generation || left->flags != right->flags)
		return false;

	return !memcmp(left->ranges, right->ranges,
		       left->nr_ranges * sizeof(left->ranges[0]));
}

static struct pkvm_ptdev *__pkvm_alloc_ptdev_locked(u16 bdf)
{
	struct pkvm_ptdev *ptdev = NULL;
	unsigned long index;

	index = find_next_zero_bit(ptdevs_bitmap, MAX_PTDEV_NUM, 0);
	if (index < MAX_PTDEV_NUM) {
		__set_bit(index, ptdevs_bitmap);
		ptdev = &pkvm_ptdev[index];
		ptdev->bdf = bdf;
		ptdev->guest_segment = 0;
		ptdev->guest_bdf = 0;
		ptdev->guest_pci_id_valid = false;
		ptdev->index = index;
		ptdev->owner = PKVM_PTDEV_OWNER_HOST;
		ptdev->assignment_state = PKVM_PTDEV_DETACHED;
		ptdev->guest_contract_published = false;
		ptdev->managed_bar_mask = 0;
		ptdev->touched_bar_mask = 0;
		ptdev->touched_mmio_range_count = 0;
		ptdev->mmio_metadata_valid = false;
		ptdev->vm_handle = PKVM_PTDEV_VM_UNBOUND;
		memset(ptdev->bars, 0, sizeof(ptdev->bars));
		memset(ptdev->touched_mmio_ranges, 0,
		       sizeof(ptdev->touched_mmio_ranges));
		memset(&ptdev->mmio_metadata, 0, sizeof(ptdev->mmio_metadata));
		INIT_LIST_HEAD(&ptdev->vm_node);
		INIT_LIST_HEAD(&ptdev->group_node);
		atomic_set(&ptdev->refcount, 1);
		pkvm_spin_lock_init(&ptdev->lock);
		hash_add(ptdev_hasht, &ptdev->hnode, bdf);
	}

	return ptdev;
}

static struct pkvm_ptdev *__pkvm_get_ptdev_locked(u16 bdf)
{
	struct pkvm_ptdev *ptdev = NULL, *tmp;

	hash_for_each_possible(ptdev_hasht, tmp, hnode, bdf) {
		if (match_ptdev(tmp, bdf)) {
			ptdev = atomic_inc_not_zero(&tmp->refcount) ? tmp : NULL;
			if (ptdev)
				break;
		}
	}

	return ptdev;
}

static const struct pkvm_boot_ptdev_manifest_entry *
pkvm_boot_ptdev_manifest_lookup(u16 bdf)
{
	int idx;

	for (idx = 0; idx < pkvm_hyp->boot_ptdev_cnt; idx++)
		if (pkvm_hyp->boot_ptdev_manifest[idx].bdf == bdf)
			return &pkvm_hyp->boot_ptdev_manifest[idx];

	return NULL;
}

static void pkvm_ptdev_clear_touched_mmio_ranges_locked(struct pkvm_ptdev *ptdev)
{
	ptdev->touched_bar_mask = 0;
	ptdev->touched_mmio_range_count = 0;
	memset(ptdev->touched_mmio_ranges, 0,
	       sizeof(ptdev->touched_mmio_ranges));
}

static void pkvm_ptdev_clear_bar_state_locked(struct pkvm_ptdev *ptdev)
{
	memset(ptdev->bars, 0, sizeof(ptdev->bars));
	ptdev->managed_bar_mask = 0;
	pkvm_ptdev_clear_touched_mmio_ranges_locked(ptdev);
}

static int pkvm_prepare_ptdev_bar_resources_locked(struct pkvm_ptdev *ptdev)
{
	const struct pkvm_boot_ptdev_manifest_entry *entry;
	int idx;

	if (ptdev->managed_bar_mask)
		return 0;

	entry = pkvm_boot_ptdev_manifest_lookup(ptdev->bdf);
	if (!entry)
		return -EPERM;

	pkvm_ptdev_clear_bar_state_locked(ptdev);
	for (idx = 0; idx < PCI_STD_NUM_BARS; idx++) {
		const struct pkvm_boot_ptdev_bar_entry *bar = &entry->bars[idx];

		if (!bar->size)
			continue;
		if (!PAGE_ALIGNED(bar->base) || !PAGE_ALIGNED(bar->size))
			return -EINVAL;

		ptdev->bars[idx].bar_index = idx;
		ptdev->bars[idx].hpa = bar->base;
		ptdev->bars[idx].size = bar->size;
		ptdev->bars[idx].progress = PKVM_PTDEV_BAR_HOST_VISIBLE;
		ptdev->managed_bar_mask |= BIT(idx);
	}

	return ptdev->managed_bar_mask ? 0 : -ENODEV;
}

static bool pkvm_ptdev_bar_contains_range_locked(struct pkvm_ptdev *ptdev,
						 u8 bar_index, u64 offset, u64 size)
{
	struct pkvm_ptdev_bar_resource *bar;

	if (bar_index >= PCI_STD_NUM_BARS || !size)
		return false;
	if (!(ptdev->managed_bar_mask & BIT(bar_index)))
		return false;
	bar = &ptdev->bars[bar_index];
	if (offset > U64_MAX - size)
		return false;

	return offset + size <= bar->size;
}

static int pkvm_ptdev_range_hpa_locked(struct pkvm_ptdev *ptdev,
				       const struct kvm_protected_vm_ptdev_mmio_range *range,
				       u64 *hpa)
{
	struct pkvm_ptdev_bar_resource *bar;

	if (!pkvm_ptdev_bar_contains_range_locked(ptdev, range->bar_index,
						  range->bar_offset, range->size))
		return -EPERM;

	bar = &ptdev->bars[range->bar_index];
	if (bar->hpa > U64_MAX - range->bar_offset)
		return -EINVAL;

	*hpa = bar->hpa + range->bar_offset;
	return 0;
}

static bool pkvm_ptdev_allows_guest_bar_mapping_locked(struct pkvm_ptdev *ptdev)
{
	enum pkvm_ptdev_owner owner = READ_ONCE(ptdev->owner);
	enum pkvm_ptdev_assignment_state state =
		READ_ONCE(ptdev->assignment_state);

	return owner == PKVM_PTDEV_OWNER_HYP &&
	       (state == PKVM_PTDEV_HOST_REVOKED ||
		state == PKVM_PTDEV_GUEST_ASSIGNED);
}

static bool pkvm_boot_ptdev_bar_contains(
	const struct pkvm_boot_ptdev_manifest_entry *entry,
	u64 hpa, u64 size)
{
	u64 end;
	int idx;

	if (!entry || !size)
		return false;

	if (hpa > U64_MAX - size)
		return false;

	end = hpa + size;
	for (idx = 0; idx < ARRAY_SIZE(entry->bars); idx++) {
		u64 bar_base = entry->bars[idx].base;
		u64 bar_size = entry->bars[idx].size;

		if (!bar_size)
			continue;
		if (bar_base > U64_MAX - bar_size)
			continue;
		if (hpa >= bar_base && end <= bar_base + bar_size)
			return true;
	}

	return false;
}

bool pkvm_host_hpa_hits_boot_ptdev_bar(u64 hpa, u64 size)
{
	int idx;

	for (idx = 0; idx < pkvm_hyp->boot_ptdev_cnt; idx++) {
		const struct pkvm_boot_ptdev_manifest_entry *entry;

		entry = &pkvm_hyp->boot_ptdev_manifest[idx];
		if (pkvm_boot_ptdev_bar_contains(entry, hpa, size))
			return true;
	}

	return false;
}

bool pkvm_is_boot_ptdev(u16 bdf)
{
	return pkvm_boot_ptdev_manifest_lookup(bdf) != NULL;
}

bool pkvm_vm_mmio_mapping_allowed(struct pkvm_vm *vm, u64 gpa, u64 hpa, u64 size)
{
	u16 i;
	bool hit = false;

	if (!vm || !size || !PAGE_ALIGNED(gpa) || !PAGE_ALIGNED(hpa) ||
	    !PAGE_ALIGNED(size) || gpa > U64_MAX - size || hpa > U64_MAX - size)
		return false;

	/* Only published contracts authorize mappings, with identical offsets. */
	pkvm_spin_lock(&vm->lock);
	for (i = 0; i < vm->mmio_allow_nr_ranges; i++) {
		const struct pkvm_guest_mmio_allow_range *allow =
			&vm->mmio_allow_ranges[i];

		if (gpa < allow->guest_gpa ||
		    gpa + size > allow->guest_gpa + allow->size)
			continue;

		if (hpa >= vm->mmio_allow_hpa[i] &&
		    hpa - vm->mmio_allow_hpa[i] == gpa - allow->guest_gpa) {
			hit = true;
			break;
		}
	}
	pkvm_spin_unlock(&vm->lock);

	return hit;
}

bool pkvm_vm_gpa_overlaps_mmio(struct pkvm_vm *vm, u64 gpa, u64 size)
{
	u16 i;
	bool hit = false;

	if (!vm || !size || gpa > U64_MAX - size)
		return false;

	pkvm_spin_lock(&vm->lock);
	for (i = 0; i < vm->mmio_allow_nr_ranges; i++) {
		const struct pkvm_guest_mmio_allow_range *allow =
			&vm->mmio_allow_ranges[i];

		if (gpa < allow->guest_gpa + allow->size &&
		    allow->guest_gpa < gpa + size) {
			hit = true;
			break;
		}
	}
	pkvm_spin_unlock(&vm->lock);
	return hit;
}

/* Caller holds vm->lock. A generation describes the whole VM snapshot. */
static void pkvm_advance_mmio_generation(struct pkvm_vm *vm)
{
	if (!++vm->mmio_allow_generation)
		vm->mmio_allow_generation = 1;
}

/* Caller holds ptdev->lock. Validate before changing any published entry. */
static int pkvm_add_vm_mmio_allowlist(
	struct pkvm_vm *vm, struct pkvm_ptdev *ptdev)
{
	const struct kvm_ptdev_mmio_metadata *metadata = &ptdev->mmio_metadata;
	u64 hpas[KVM_PROTECTED_VM_PTDEV_MMIO_MAX_RANGES];
	u16 nr_ranges, i, j;
	int ret = 0;

	/* Derive physical addresses from trusted BAR resources, never the host. */
	for (i = 0; i < metadata->nr_ranges; i++) {
		ret = pkvm_ptdev_range_hpa_locked(ptdev, &metadata->ranges[i], &hpas[i]);
		if (ret)
			return ret;
		if (hpas[i] > U64_MAX - metadata->ranges[i].size)
			return -EINVAL;
	}

	pkvm_spin_lock(&vm->lock);
	nr_ranges = vm->mmio_allow_nr_ranges;
	if (metadata->nr_ranges > ARRAY_SIZE(vm->mmio_allow_ranges) - nr_ranges) {
		ret = -E2BIG;
		goto out;
	}
	for (i = 0; i < metadata->nr_ranges; i++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&metadata->ranges[i];

		for (j = 0; j < nr_ranges; j++) {
			const struct pkvm_guest_mmio_allow_range *allow =
				&vm->mmio_allow_ranges[j];

			if (range->guest_gpa < allow->guest_gpa + allow->size &&
			    allow->guest_gpa < range->guest_gpa + range->size) {
				ret = -EINVAL;
				goto out;
			}
		}
	}

	for (i = 0; i < metadata->nr_ranges; i++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&metadata->ranges[i];
		struct pkvm_guest_mmio_allow_range *allow;

		vm->mmio_allow_owner_bdf[nr_ranges] = metadata->bdf;
		vm->mmio_allow_hpa[nr_ranges] = hpas[i];
		allow = &vm->mmio_allow_ranges[nr_ranges++];
		allow->guest_gpa = range->guest_gpa;
		allow->size = range->size;
		allow->flags = PKVM_GUEST_MMIO_ALLOW_FLAG_DIRECT_BAR;
	}

	vm->mmio_allow_nr_ranges = nr_ranges;
	pkvm_advance_mmio_generation(vm);
out:
	pkvm_spin_unlock(&vm->lock);
	return ret;
}

static int pkvm_remove_vm_mmio_allowlist(struct pkvm_vm *vm, u16 bdf)
{
	u16 src, dst = 0, old_count;
	int ret;

	pkvm_spin_lock(&vm->lock);
	/* No P2P map may observe the old allowlist after this unmap. */
	ret = pkvm_iommu_unmap_p2p(vm);
	if (ret) {
		pkvm_spin_unlock(&vm->lock);
		return ret;
	}
	old_count = vm->mmio_allow_nr_ranges;
	for (src = 0; src < old_count; src++) {
		if (vm->mmio_allow_owner_bdf[src] == bdf)
			continue;
		vm->mmio_allow_ranges[dst] = vm->mmio_allow_ranges[src];
		vm->mmio_allow_hpa[dst] = vm->mmio_allow_hpa[src];
		vm->mmio_allow_owner_bdf[dst++] = vm->mmio_allow_owner_bdf[src];
	}
	vm->mmio_allow_nr_ranges = dst;
	if (dst != old_count)
		pkvm_advance_mmio_generation(vm);
	for (; dst < old_count; dst++) {
		memset(&vm->mmio_allow_ranges[dst], 0,
		       sizeof(vm->mmio_allow_ranges[dst]));
		vm->mmio_allow_owner_bdf[dst] = 0;
		vm->mmio_allow_hpa[dst] = 0;
	}
	pkvm_spin_unlock(&vm->lock);
	return 0;
}

struct pkvm_ptdev *pkvm_get_ptdev(u16 bdf)
{
	struct pkvm_ptdev *ptdev = NULL;

	pkvm_spin_lock(&ptdev_lock);

	ptdev = __pkvm_get_ptdev_locked(bdf);

	pkvm_spin_unlock(&ptdev_lock);
	return ptdev;
}

int pkvm_get_or_create_ptdev(u16 bdf,
				      struct pkvm_ptdev **ptdev)
{
	struct pkvm_ptdev *found;
	int ret;

	if (!ptdev)
		return -EINVAL;

	pkvm_spin_lock(&ptdev_lock);

	if (!pkvm_is_boot_ptdev(bdf)) {
		ret = -EPERM;
		goto out_unlock;
	}

	found = __pkvm_get_ptdev_locked(bdf);
	if (found) {
		*ptdev = found;
		ret = 0;
		goto out_unlock;
	}

	found = __pkvm_alloc_ptdev_locked(bdf);
	if (!found) {
		ret = -ENODEV;
		goto out_unlock;
	}

	*ptdev = found;
	ret = 0;

out_unlock:
	pkvm_spin_unlock(&ptdev_lock);
	return ret;
}

void pkvm_put_ptdev(struct pkvm_ptdev *ptdev)
{
	if (!atomic_dec_and_test(&ptdev->refcount))
		return;

	pkvm_spin_lock(&ptdev_lock);

	hlist_del(&ptdev->hnode);

	__clear_bit(ptdev->index, ptdevs_bitmap);

	memset(ptdev, 0, sizeof(struct pkvm_ptdev));

	pkvm_spin_unlock(&ptdev_lock);
}

static int pkvm_restore_ptdev_bars_locked(struct pkvm_vm *vm,
					  struct pkvm_ptdev *ptdev);
static int pkvm_withdraw_ptdev_mmio_contract_locked(struct pkvm_vm *vm,
						     struct pkvm_ptdev *ptdev);

/* Detach drops the attach reference; group release drops the group reference. */
int pkvm_detach_ptdev(struct pkvm_ptdev *ptdev, struct pkvm_vm *vm)
{
	struct pkvm_ptdev_group *group;
	int ret;

	pkvm_ptdev_groups_lock();
	group = pkvm_ptdev_group_lookup(ptdev->bdf);
	pkvm_spin_lock(&ptdev->lock);
	if (!group || !group->nr_open_devs ||
	    group->vm_handle != vm->kvm.arch.pkvm.handle ||
	    ptdev->vm_handle != vm->kvm.arch.pkvm.handle) {
		ret = -ENODEV;
		goto out_unlock;
	}
	pkvm_spin_lock(&vm->lock);
	if (vm->mmio_metadata_busy) {
		pkvm_spin_unlock(&vm->lock);
		ret = -EBUSY;
		goto out_unlock;
	}
	vm->mmio_metadata_busy = true;
	pkvm_spin_unlock(&vm->lock);

	ret = pkvm_restore_ptdev_bars_locked(vm, ptdev);
	if (ret) {
		pkvm_err("pkvm: detach ptdev restore failed bdf=0x%x ret=%d\n",
			 ptdev->bdf, ret);
		goto out_busy;
	}

	/* Return retained BAR ranges only after the last member is withdrawn. */
	if (group->nr_open_devs == 1) {
		/* Release takes member locks; keep only the outer group lock here. */
		pkvm_spin_unlock(&ptdev->lock);
		ret = pkvm_ptdev_group_release(group);
		pkvm_spin_lock(&ptdev->lock);
		if (ret)
			goto out_busy;
	}
	group->nr_open_devs--;

	pkvm_spin_lock(&vm->lock);
	/* The rebuilt contract excludes this paused device; synchronize readers. */
	pkvm_iommu_lock_bindings();
	list_del(&ptdev->vm_node);
	ptdev->guest_pci_id_valid = false;
	ptdev->guest_segment = 0;
	ptdev->guest_bdf = 0;
	ptdev->mmio_metadata_valid = false;
	ptdev->guest_contract_published = false;
	memset(&ptdev->mmio_metadata, 0, sizeof(ptdev->mmio_metadata));
	ptdev->vm_handle = PKVM_PTDEV_VM_UNBOUND;
	ptdev->assignment_state = PKVM_PTDEV_DETACHED;
	pkvm_iommu_unlock_bindings();
	pkvm_spin_unlock(&vm->lock);

out_busy:
	pkvm_spin_lock(&vm->lock);
	vm->mmio_metadata_busy = false;
	pkvm_spin_unlock(&vm->lock);
out_unlock:
	pkvm_spin_unlock(&ptdev->lock);
	pkvm_ptdev_groups_unlock();
	if (!ret)
		pkvm_put_ptdev(ptdev);
	return ret;
}

static u64 pkvm_host_ept_mmio_prot(void)
{
	struct pkvm_pgtable *host_ept = pkvm_host_ept_get();

	return host_ept->pgt_ops->pte_mk_pgstate(PKVM_PAGE_OWNED) |
	       host_ept->pgt_ops->calc_pte_perm(true, true, true) |
	       host_ept->pgt_ops->calc_pte_memtype(true);
}

/* Called with the group and ptdev locks held. */
int pkvm_restore_ptdev_mmio_ranges_locked(struct pkvm_ptdev *ptdev)
{
	u64 prot = pkvm_host_ept_mmio_prot();
	u16 idx;
	int ret;

	if (!ptdev->touched_mmio_range_count)
		return 0;

	for (idx = 0; idx < ptdev->touched_mmio_range_count; idx++)
		ptdev->touched_mmio_ranges[idx].progress =
			PKVM_PTDEV_BAR_RESTORING;

	for (idx = 0; idx < ptdev->touched_mmio_range_count; idx++) {
		struct pkvm_ptdev_mmio_range_state *range =
			&ptdev->touched_mmio_ranges[idx];

		ret = pkvm_host_ept_restore_mmio_idmap(range->hpa, range->size,
						       prot);
		if (ret)
			return ret;
		pkvm_dbg("pkvm: ptdev MMIO range restored bdf=0x%x bar=%u hpa=0x%llx size=0x%llx\n",
			 ptdev->bdf, range->bar_index, range->hpa, range->size);
	}

	for (idx = 0; idx < ptdev->touched_mmio_range_count; idx++) {
		struct pkvm_ptdev_mmio_range_state *range =
			&ptdev->touched_mmio_ranges[idx];

		range->progress = PKVM_PTDEV_BAR_HOST_VISIBLE;
		ptdev->bars[range->bar_index].progress =
			PKVM_PTDEV_BAR_HOST_VISIBLE;
	}
	pkvm_ptdev_clear_touched_mmio_ranges_locked(ptdev);
	ptdev->owner = PKVM_PTDEV_OWNER_HOST;
	return 0;
}

static int pkvm_record_ptdev_mmio_range_locked(struct pkvm_ptdev *ptdev,
					       u8 bar_index, u64 hpa, u64 size)
{
	struct pkvm_ptdev_mmio_range_state *state;

	if (ptdev->touched_mmio_range_count >=
	    ARRAY_SIZE(ptdev->touched_mmio_ranges))
		return -E2BIG;

	state = &ptdev->touched_mmio_ranges[ptdev->touched_mmio_range_count++];
	state->bar_index = bar_index;
	state->hpa = hpa;
	state->size = size;
	state->progress = PKVM_PTDEV_BAR_REVOKED;
	ptdev->touched_bar_mask |= BIT(bar_index);
	ptdev->bars[bar_index].progress = PKVM_PTDEV_BAR_REVOKED;
	return 0;
}

static int pkvm_revoke_ptdev_bars_locked(struct pkvm_ptdev *ptdev)
{
	struct pkvm_ptdev_group *group = pkvm_ptdev_group_lookup(ptdev->bdf);
	u16 idx;
	int ret;

	if (!group || group->vm_handle != ptdev->vm_handle || group->restoring)
		return -EPERM;
	if (ptdev->owner == PKVM_PTDEV_OWNER_HYP) {
		/* Metadata validation checked the retained physical ranges. */
		ptdev->assignment_state = PKVM_PTDEV_HOST_REVOKED;
		return 0;
	}
	if (!ptdev->mmio_metadata_valid)
		return -EAGAIN;

	ret = pkvm_prepare_ptdev_bar_resources_locked(ptdev);
	if (ret)
		return ret;

	ptdev->assignment_state = PKVM_PTDEV_ATTACHING;
	for (idx = 0; idx < ptdev->mmio_metadata.nr_ranges; idx++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&ptdev->mmio_metadata.ranges[idx];
		u64 hpa;

		if (range->kind != KVM_PROTECTED_VM_PTDEV_MMIO_KIND_DIRECT_BAR)
			return -EINVAL;

		ret = pkvm_ptdev_range_hpa_locked(ptdev, range, &hpa);
		if (ret)
			return ret;

		/* Record before revocation; an identical retry reuses the records. */
		if (idx >= ptdev->touched_mmio_range_count) {
			ret = pkvm_record_ptdev_mmio_range_locked(ptdev, range->bar_index,
								  hpa, range->size);
			if (ret)
				return ret;
		}
		ret = pkvm_host_ept_annotate_mmio_owner(hpa, range->size,
							PKVM_ID_PTDEV_MMIO);
		/* Even partial revocation stays protected until group release. */
		if (ret)
			return ret;

		pkvm_dbg("pkvm: ptdev MMIO range revoked bdf=0x%x bar=%u hpa=0x%llx size=0x%llx guest_gpa=0x%llx offset=0x%llx\n",
			 ptdev->bdf, range->bar_index, hpa, range->size,
			 range->guest_gpa, range->bar_offset);
	}

	ptdev->owner = PKVM_PTDEV_OWNER_HYP;
	ptdev->assignment_state = PKVM_PTDEV_HOST_REVOKED;
	return 0;
}

static int pkvm_restore_ptdev_bars_locked(struct pkvm_vm *vm,
					  struct pkvm_ptdev *ptdev)
{
	u16 idx;
	int ret;

	/* Withdrawal clears published; retain whether guest mappings may exist. */
	ptdev->guest_mmio_unmap_pending |= ptdev->guest_contract_published;
	WRITE_ONCE(ptdev->assignment_state, PKVM_PTDEV_RESTORING);
	ret = pkvm_withdraw_ptdev_mmio_contract_locked(vm, ptdev);
	if (ret)
		return ret;

	ret = pkvm_iommu_pause_dev_dma(ptdev);
	if (ret)
		return ret;

	/* Rebuild for the survivors before any BAR is returned to the host. */
	ret = pkvm_iommu_rebuild_p2p(vm);
	if (ret)
		return ret;

	/* Revoke guest CPU access before returning any BAR range to the host. */
	for (idx = 0; ptdev->guest_mmio_unmap_pending &&
	     idx < ptdev->mmio_metadata.nr_ranges; idx++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&ptdev->mmio_metadata.ranges[idx];
		u64 hpa;

		ret = pkvm_ptdev_range_hpa_locked(ptdev, range, &hpa);
		if (ret)
			return ret;
		/* MMU helpers also set current_vm for page-table callbacks. */
		pkvm_guest_mmu_lock(vm);
		ret = pkvm_pgtable_unmap(&vm->mmu, range->guest_gpa, hpa,
					 range->size);
		pkvm_guest_mmu_unlock(vm);
		if (ret)
			return ret;
	}
	ptdev->guest_mmio_unmap_pending = false;

	/* Group release returns these ranges after all members are withdrawn. */
	/* Remain excluded from binding authorization until unlink/rollback ends. */
	return 0;
}

int pkvm_attach_ptdev(u16 bdf, struct pkvm_vm *vm)
{
	struct pkvm_ptdev *ptdev;
	struct pkvm_ptdev_group *group;
	int rollback_ret;
	int vm_handle;
	int ret;

	pkvm_ptdev_groups_lock();
	group = pkvm_ptdev_group_lookup(bdf);
	ret = pkvm_get_or_create_ptdev(bdf, &ptdev);
	if (ret == -EPERM)
		pkvm_err("%s: reject bdf 0x%x outside boot manifest\n",
			 __func__, bdf);
	if (ret)
		goto unlock_groups;

	/* The group lock serializes VM ownership while member locks are acquired. */
	vm_handle = vm->kvm.arch.pkvm.handle;
	if (ptdev->vm_handle != PKVM_PTDEV_VM_UNBOUND) {
		pkvm_err("%s: ptdev with bdf 0x%x is already attached\n",
			 __func__, bdf);
		ret = -ENODEV;
		goto out_put;
	}

	ret = pkvm_ptdev_group_acquire(group, vm_handle);
	if (ret)
		goto out_put;

	pkvm_spin_lock(&ptdev->lock);
	pkvm_spin_lock(&vm->lock);
	if (vm->mmio_metadata_busy) {
		ret = -EBUSY;
		goto unlock_vm;
	}
	/* Validate DMA and prepare pending before disturbing the running members. */
	ret = pkvm_iommu_attach_ptdev_locked(ptdev, vm_handle);
	if (ret)
		goto unlock_vm;
	/* Hot-add must withdraw the live contract before changing membership. */
	ret = pkvm_iommu_unmap_p2p(vm);
	if (ret)
		goto unlock_vm;
	ptdev->vm_handle = vm_handle;
	ptdev->assignment_state = PKVM_PTDEV_ATTACHING;
	list_add_tail(&ptdev->vm_node, &vm->ptdev_head);
	/* Reattach reuses the reference retained until the group returns BARs. */
	if (list_empty(&ptdev->group_node)) {
		atomic_inc(&ptdev->refcount);
		list_add_tail(&ptdev->group_node, &group->retained_devs);
	}
	/* The outer lock also covers the in-progress attach reservation. */
	group->nr_open_devs++;
	pkvm_spin_unlock(&vm->lock);
	pkvm_spin_unlock(&ptdev->lock);
	pkvm_ptdev_groups_unlock();
	return 0;

unlock_vm:
	pkvm_spin_unlock(&vm->lock);
	pkvm_spin_unlock(&ptdev->lock);
	/* A failed later attach must preserve the first member's protection. */
	if (!group->nr_open_devs) {
		rollback_ret = pkvm_ptdev_group_release(group);
		if (rollback_ret)
			ret = rollback_ret;
	}
out_put:
	pkvm_put_ptdev(ptdev);
unlock_groups:
	pkvm_ptdev_groups_unlock();
	return ret;
}

int pkvm_register_ptdev_pci_id(struct pkvm_vm *vm, u64 host_id, u64 guest_id)
{
	struct pkvm_ptdev *ptdev, *other;
	u16 guest_segment, guest_bdf;
	int ret = 0;

	/* Physical ptdev lookup currently supports only PCI segment zero. */
	if (host_id > U16_MAX || guest_id > U32_MAX)
		return -EINVAL;

	guest_segment = guest_id >> 16;
	guest_bdf = guest_id;
	ptdev = pkvm_get_ptdev(host_id);
	if (!ptdev)
		return -ENODEV;

	/* Keep the existing ptdev -> VM lock order used by BAR publication. */
	pkvm_spin_lock(&ptdev->lock);
	pkvm_spin_lock(&vm->lock);
	if (ptdev->vm_handle != vm->kvm.arch.pkvm.handle) {
		ret = -EPERM;
		goto out;
	}
	if (ptdev->assignment_state != PKVM_PTDEV_GUEST_ASSIGNED ||
	    !ptdev->guest_contract_published) {
		ret = -EAGAIN;
		goto out;
	}
	if (ptdev->guest_pci_id_valid) {
		ret = ptdev->guest_segment == guest_segment &&
		      ptdev->guest_bdf == guest_bdf ? 0 : -EBUSY;
		goto out;
	}

	/* vm->lock serializes duplicate guest PCI identity checks. */
	list_for_each_entry(other, &vm->ptdev_head, vm_node) {
		if (other != ptdev && other->guest_pci_id_valid &&
		    other->guest_segment == guest_segment &&
		    other->guest_bdf == guest_bdf) {
			ret = -EBUSY;
			goto out;
		}
	}

	ptdev->guest_segment = guest_segment;
	ptdev->guest_bdf = guest_bdf;
	ptdev->guest_pci_id_valid = true;
out:
	pkvm_spin_unlock(&vm->lock);
	pkvm_spin_unlock(&ptdev->lock);
	pkvm_put_ptdev(ptdev);
	return ret;
}

int pkvm_remove_ptdev(u16 bdf, struct pkvm_vm *vm)
{
	struct pkvm_ptdev *ptdev;
	int ret;

	ptdev = pkvm_get_ptdev(bdf);
	if (!ptdev)
		return -ENODEV;

	ret = pkvm_detach_ptdev(ptdev, vm);
	/* Drop the lookup reference, even if detach failed. */
	pkvm_put_ptdev(ptdev);
	return ret;
}

int pkvm_vm_destroy_ptdevs(struct pkvm_vm *vm)
{
	struct pkvm_ptdev *ptdev, *tmp;
	int ret;

	pkvm_spin_lock(&vm->lock);
	vm->ptdev_teardown = true;
	list_for_each_entry_safe(ptdev, tmp, &vm->ptdev_head, vm_node) {
		if (!atomic_inc_not_zero(&ptdev->refcount)) {
			pkvm_err("pkvm: destroy_ptdevs: ptdev bdf=0x%x refcount already zero\n",
				 ptdev->bdf);
			pkvm_spin_unlock(&vm->lock);
			return -EIO;
		}
		pkvm_spin_unlock(&vm->lock);

		ret = pkvm_detach_ptdev(ptdev, vm);
		pkvm_put_ptdev(ptdev);
		if (ret)
			return ret;

		pkvm_spin_lock(&vm->lock);
	}
	pkvm_spin_unlock(&vm->lock);
	return pkvm_ptdev_groups_release_vm(vm->kvm.arch.pkvm.handle);
}

/* Metadata has passed BAR bounds and overlap checks; ignore guest placement. */
static int pkvm_validate_retained_mmio_ranges_locked(struct pkvm_ptdev *ptdev,
						     const struct kvm_ptdev_mmio_metadata *metadata)
{
	u16 i, j;
	int ret;

	if (metadata->nr_ranges != ptdev->touched_mmio_range_count)
		return -EPERM;

	for (i = 0; i < metadata->nr_ranges; i++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&metadata->ranges[i];
		u64 hpa;

		ret = pkvm_ptdev_range_hpa_locked(ptdev, range, &hpa);
		if (ret)
			return ret;

		for (j = 0; j < ptdev->touched_mmio_range_count; j++) {
			const struct pkvm_ptdev_mmio_range_state *saved =
				&ptdev->touched_mmio_ranges[j];

			if (range->bar_index == saved->bar_index &&
			    hpa == saved->hpa && range->size == saved->size)
				break;
		}
		if (j == ptdev->touched_mmio_range_count)
			return -EPERM;
	}

	return 0;
}

static int pkvm_validate_ptdev_mmio_metadata_locked(
	struct pkvm_ptdev *ptdev,
	const struct kvm_ptdev_mmio_metadata *metadata)
{
	u16 i, j;
	int ret;

	ret = pkvm_prepare_ptdev_bar_resources_locked(ptdev);
	if (ret)
		return ret;

	for (i = 0; i < metadata->nr_ranges; i++) {
		const struct kvm_protected_vm_ptdev_mmio_range *range =
			&metadata->ranges[i];

		if (!range->size || !PAGE_ALIGNED(range->guest_gpa) ||
		    !PAGE_ALIGNED(range->size) || !PAGE_ALIGNED(range->bar_offset) ||
		    range->guest_gpa > U64_MAX - range->size ||
		    range->bar_offset > U64_MAX - range->size ||
		    range->__reserved16 || range->__reserved32 ||
		    range->kind != KVM_PROTECTED_VM_PTDEV_MMIO_KIND_DIRECT_BAR)
			return -EINVAL;
		if (!pkvm_ptdev_bar_contains_range_locked(ptdev,
				range->bar_index, range->bar_offset, range->size))
			return -EPERM;
		for (j = 0; j < i; j++) {
			const struct kvm_protected_vm_ptdev_mmio_range *prev =
				&metadata->ranges[j];

			if (range->guest_gpa < prev->guest_gpa + prev->size &&
			    prev->guest_gpa < range->guest_gpa + range->size)
				return -EINVAL;
			if (range->bar_index == prev->bar_index &&
			    range->bar_offset < prev->bar_offset + prev->size &&
			    prev->bar_offset < range->bar_offset + range->size)
				return -EINVAL;
		}
	}

	if (ptdev->owner == PKVM_PTDEV_OWNER_HYP)
		return pkvm_validate_retained_mmio_ranges_locked(ptdev, metadata);

	return 0;
}

static int pkvm_rollback_ptdev_mmio_contract_locked(struct pkvm_vm *vm,
						    struct pkvm_ptdev *ptdev, int error)
{
	int ret;

	pkvm_err("pkvm: MMIO contract rejected vm=%d bdf=0x%x ranges=%u ret=%d\n",
		 vm->kvm.arch.pkvm.handle, ptdev->bdf,
		 ptdev->mmio_metadata.nr_ranges, error);
	/* Withdraw partial maps, then rebuild only the surviving devices. */
	ret = pkvm_restore_ptdev_bars_locked(vm, ptdev);
	if (ret) {
		pkvm_err("pkvm: MMIO publish rollback failed bdf=0x%x ret=%d\n",
			 ptdev->bdf, ret);
		return ret;
	}
	/* Group protection remains held while this device retries publication. */
	ptdev->assignment_state = PKVM_PTDEV_ATTACHING;
	return error;
}

static int pkvm_publish_ptdev_mmio_contract_locked(struct pkvm_vm *vm,
						   struct pkvm_ptdev *ptdev)
{
	struct range ranges[KVM_PROTECTED_VM_PTDEV_MMIO_MAX_RANGES];
	u16 idx;
	int ret;

	if (!ptdev->mmio_metadata_valid)
		return 0;
	if (ptdev->guest_contract_published)
		return 0;

	ret = pkvm_revoke_ptdev_bars_locked(ptdev);
	if (ret)
		goto rollback;

	for (idx = 0; idx < ptdev->touched_mmio_range_count; idx++) {
		const struct pkvm_ptdev_mmio_range_state *range =
			&ptdev->touched_mmio_ranges[idx];

		ranges[idx].start = range->hpa;
		ranges[idx].end = range->hpa + range->size - 1;
	}
	/* Recheck host DMA revocation even when retained EPT protection is reused. */
	ret = pkvm_iommu_revoke_host_mmio(ranges, ptdev->touched_mmio_range_count);
	if (ret)
		goto rollback;

	if (!pkvm_ptdev_allows_guest_bar_mapping_locked(ptdev)) {
		ret = -EAGAIN;
		goto rollback;
	}

	ret = pkvm_add_vm_mmio_allowlist(vm, ptdev);
	if (!ret) {
		/* Include the new ranges while DMA is still paused. */
		ptdev->guest_contract_published = true;
		ret = pkvm_iommu_rebuild_p2p(vm);
	}
	if (!ret)
		ret = pkvm_iommu_resume_dev_dma(ptdev,
						vm->kvm.arch.pkvm.handle);
	if (ret)
		goto rollback;
	for (idx = 0; idx < ptdev->touched_mmio_range_count; idx++) {
		struct pkvm_ptdev_mmio_range_state *range =
			&ptdev->touched_mmio_ranges[idx];

		range->progress = PKVM_PTDEV_BAR_CONTRACT_PUBLISHED;
		ptdev->bars[range->bar_index].progress =
			PKVM_PTDEV_BAR_CONTRACT_PUBLISHED;
	}
	ptdev->guest_contract_published = true;
	ptdev->assignment_state = PKVM_PTDEV_GUEST_ASSIGNED;
	return 0;
rollback:
	return pkvm_rollback_ptdev_mmio_contract_locked(vm, ptdev, ret);
}

static int pkvm_withdraw_ptdev_mmio_contract_locked(struct pkvm_vm *vm,
						     struct pkvm_ptdev *ptdev)
{
	int ret;

	/* Source-only devices also require checked withdrawal of the old P2P map. */
	ret = pkvm_remove_vm_mmio_allowlist(vm, ptdev->bdf);
	if (!ret)
		ptdev->guest_contract_published = false;
	return ret;
}

int pkvm_set_ptdev_mmio_metadata(struct pkvm_vm *vm,
				 const struct kvm_ptdev_mmio_metadata *metadata)
{
	struct pkvm_ptdev *ptdev;
	int vm_handle;
	int ret = 0;
	bool busy = false;

	if (!metadata || metadata->segment)
		return -EINVAL;

	ptdev = pkvm_get_ptdev(metadata->bdf);
	if (!ptdev)
		return -ENODEV;

	vm_handle = vm->kvm.arch.pkvm.handle;

	pkvm_ptdev_groups_lock();
	pkvm_spin_lock(&ptdev->lock);
	if (ptdev->vm_handle != vm_handle) {
		ret = -ENODEV;
		goto out;
	}
	pkvm_spin_lock(&vm->lock);
	if (vm->mmio_metadata_busy) {
		ret = -EBUSY;
	} else {
		vm->mmio_metadata_busy = true;
		busy = true;
	}
	pkvm_spin_unlock(&vm->lock);
	if (ret)
		goto out;

	/* Allow one immutable metadata snapshot per completed attachment. */
	if (ptdev->assignment_state != PKVM_PTDEV_ATTACHING) {
		ret = -EAGAIN;
		goto out;
	}

	/* Recover the existing P2P map on malformed metadata for this attachment. */
	if (!metadata->nr_ranges ||
	    metadata->nr_ranges > KVM_PROTECTED_VM_PTDEV_MMIO_MAX_RANGES ||
	    metadata->flags || metadata->generation != 1) {
		ret = -EINVAL;
		goto rollback;
	}

	if (!ptdev->mmio_metadata_valid) {
		ret = pkvm_validate_ptdev_mmio_metadata_locked(ptdev, metadata);
		if (ret)
			goto rollback;
		ptdev->mmio_metadata = *metadata;
		ptdev->mmio_metadata_valid = true;
		ret = pkvm_publish_ptdev_mmio_contract_locked(vm, ptdev);
		if (ret == -EAGAIN && !vm->kvm.arch.pkvm.finalized &&
		    ptdev->assignment_state == PKVM_PTDEV_ATTACHING) {
			ret = 0;
		} else if (ret && !ptdev->touched_mmio_range_count) {
			ptdev->mmio_metadata_valid = false;
			memset(&ptdev->mmio_metadata, 0,
			       sizeof(ptdev->mmio_metadata));
		}
		goto out;
	}

	if (!pkvm_ptdev_mmio_metadata_equal(&ptdev->mmio_metadata, metadata)) {
		ret = -EBUSY;
		goto rollback;
	}
	ret = pkvm_publish_ptdev_mmio_contract_locked(vm, ptdev);
	if (ret == -EAGAIN && !vm->kvm.arch.pkvm.finalized &&
	    ptdev->assignment_state == PKVM_PTDEV_ATTACHING) {
		ret = 0;
	} else if (ret && ret != -EBUSY && !ptdev->touched_mmio_range_count) {
		ptdev->mmio_metadata_valid = false;
		memset(&ptdev->mmio_metadata, 0, sizeof(ptdev->mmio_metadata));
	}
	goto out;

rollback:
	ret = pkvm_rollback_ptdev_mmio_contract_locked(vm, ptdev, ret);
out:
	if (busy) {
		pkvm_spin_lock(&vm->lock);
		vm->mmio_metadata_busy = false;
		pkvm_spin_unlock(&vm->lock);
	}
	pkvm_spin_unlock(&ptdev->lock);
	pkvm_ptdev_groups_unlock();
	pkvm_put_ptdev(ptdev);
	return ret;
}

int pkvm_get_ptdev_mmio_info(struct pkvm_vm *vm,
			     struct pkvm_guest_mmio_info *info)
{
	if (!vm || !info)
		return -EINVAL;

	pkvm_spin_lock(&vm->lock);
	info->nr_ranges = vm->mmio_allow_nr_ranges;
	info->generation = vm->mmio_allow_generation;
	info->flags = vm->mmio_allow_flags;
	pkvm_spin_unlock(&vm->lock);
	return 0;
}

int pkvm_read_ptdev_mmio_allow_ranges(struct pkvm_vm *vm, u16 start,
				      u16 nr_ranges, u16 generation,
				      struct pkvm_guest_mmio_allow_range *ranges)
{
	int ret = 0;

	if (!vm || !ranges)
		return -EINVAL;

	pkvm_spin_lock(&vm->lock);
	/* Check before bounds: a concurrent removal may have shrunk the list. */
	if (generation != vm->mmio_allow_generation) {
		ret = -EAGAIN;
		goto out;
	}
	if (start > vm->mmio_allow_nr_ranges ||
	    nr_ranges > vm->mmio_allow_nr_ranges - start) {
		ret = -EINVAL;
		goto out;
	}

	memcpy(ranges, &vm->mmio_allow_ranges[start],
	       nr_ranges * sizeof(ranges[0]));
out:
	pkvm_spin_unlock(&vm->lock);
	return ret;
}

static int pkvm_write_guest_gpa(struct kvm_vcpu *vcpu, gpa_t gpa,
				void *data, unsigned int bytes)
{
	struct pkvm_vm *pkvm_vm = to_pkvm(vcpu->kvm);
	unsigned int remaining = bytes;
	unsigned long offset = 0;
	int ret = 0;

	pkvm_spin_lock(&pkvm_vm->mmu_lock);
	while (remaining > 0) {
		unsigned long hpa = INVALID_PAGE;
		unsigned int len, page_offset;

		page_offset = (unsigned int)(gpa + offset) & ~PAGE_MASK;
		len = min(remaining, (unsigned int)PAGE_SIZE - page_offset);

		pkvm_pgtable_lookup(&pkvm_vm->mmu, gpa + offset, &hpa, NULL, NULL);
		if (hpa == INVALID_PAGE) {
			ret = -EFAULT;
			break;
		}

		memcpy(pkvm_phys_to_virt(hpa), data + offset, len);

		offset += len;
		remaining -= len;
	}
	pkvm_spin_unlock(&pkvm_vm->mmu_lock);

	return ret;
}

int pkvm_handle_ptdev_pdma_allowed(struct kvm_vcpu *vcpu, u64 guest_segment,
				   u64 guest_bdf)
{
	struct pkvm_vm *vm = to_pkvm(vcpu->kvm);
	struct pkvm_ptdev *ptdev;
	int allowed = 0;

	if (guest_segment > U16_MAX || guest_bdf > U16_MAX)
		return -KVM_EINVAL;

	/* Registration and detach update the guest identity under vm->lock. */
	pkvm_spin_lock(&vm->lock);
	list_for_each_entry(ptdev, &vm->ptdev_head, vm_node) {
		if (!ptdev->guest_pci_id_valid ||
		    ptdev->vm_handle != vm->kvm.arch.pkvm.handle)
			continue;
		if (ptdev->guest_segment == guest_segment &&
		    ptdev->guest_bdf == guest_bdf) {
			allowed = 1;
			break;
		}
	}
	pkvm_spin_unlock(&vm->lock);

	return allowed;
}

int pkvm_handle_ptdev_mmio_info(struct kvm_vcpu *vcpu, gpa_t guest_gpa,
				unsigned long size)
{
	struct pkvm_vm *vm = to_pkvm(vcpu->kvm);
	struct pkvm_guest_mmio_info info = {};
	int ret;

	if (!guest_gpa || size < sizeof(info))
		return -KVM_EINVAL;

	ret = pkvm_get_ptdev_mmio_info(vm, &info);
	if (ret)
		return ret;

	ret = pkvm_write_guest_gpa(vcpu, guest_gpa, &info, sizeof(info));

	return ret ? -KVM_EFAULT : 0;
}

int pkvm_handle_ptdev_mmio_read(struct kvm_vcpu *vcpu, gpa_t guest_gpa,
				u16 nr_ranges, u16 start,
				unsigned long generation)
{
	struct pkvm_vm *vm = to_pkvm(vcpu->kvm);
	struct pkvm_guest_mmio_allow_range
		ranges[PKVM_GUEST_MMIO_ALLOW_MAX_RANGES];
	int ret;

	if (!guest_gpa || nr_ranges > ARRAY_SIZE(ranges) || generation > U16_MAX)
		return -KVM_EINVAL;

	ret = pkvm_read_ptdev_mmio_allow_ranges(vm, start, nr_ranges,
					      generation, ranges);
	if (ret)
		return ret;
	if (!nr_ranges)
		return 0;

	ret = pkvm_write_guest_gpa(vcpu, guest_gpa, ranges,
				   nr_ranges * sizeof(ranges[0]));

	return ret ? -KVM_EFAULT : 0;
}
